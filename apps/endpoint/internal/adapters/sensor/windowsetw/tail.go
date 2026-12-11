package windowsetw

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

type cursorState struct {
	File   string
	Offset int64
	EOF    bool
}

const (
	cursorCheckpointMaxEvents = 256
	cursorCheckpointInterval  = time.Second
)

func (b *Backend) readLoop(ctx context.Context, out chan<- contract.EventEnvelope) {
	defer close(out)
	defer func() {
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
	}()
	cursor, err := b.loadCursor()
	if err != nil {
		b.setError(err)
		return
	}
	pendingCursorEvents := 0
	lastCursorSave := time.Now()
	persistCursor := func(force bool) error {
		if !force && pendingCursorEvents < cursorCheckpointMaxEvents && time.Since(lastCursorSave) < cursorCheckpointInterval {
			return nil
		}
		if err := b.saveCursor(cursor); err != nil {
			return err
		}
		pendingCursorEvents = 0
		lastCursorSave = time.Now()
		return nil
	}
	for {
		if ctx.Err() != nil {
			return
		}
		files, err := b.eventFiles()
		if err != nil {
			b.setError(err)
			return
		}
		if cursor.File == "" {
			if len(files) == 0 {
				if !b.waitPoll(ctx) {
					return
				}
				continue
			}
			// Start at the newest retained segment. Older segments predate this
			// Agent session and may contain a large offline backlog.
			cursor.File = files[len(files)-1]
			cursor.Offset = 0
			cursor.EOF = false
			if err := persistCursor(true); err != nil {
				b.setError(err)
				return
			}
		}
		index := sort.SearchStrings(files, cursor.File)
		if index >= len(files) || files[index] != cursor.File {
			if index < len(files) {
				// The writer rotates old ETW segments while the Agent is catching up.
				// Resume from the oldest retained segment instead of terminating the
				// stream; preserve a health warning because events in the gap are lost.
				if !cursor.EOF {
					b.recordRetentionGap(cursor.File, cursor.Offset, files[index])
				}
				cursor.File, cursor.Offset, cursor.EOF = files[index], 0, false
				if err := persistCursor(true); err != nil {
					b.setError(err)
					return
				}
				continue
			}
			if !b.waitPoll(ctx) {
				return
			}
			continue
		}
		filePath := filepath.Join(b.directory, cursor.File)
		file, err := os.Open(filePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && cursor.EOF {
				if !b.waitPoll(ctx) {
					return
				}
				continue
			}
			b.setError(fmt.Errorf("open ETW segment %s: %w", cursor.File, err))
			return
		}
		if _, err := file.Seek(cursor.Offset, io.SeekStart); err != nil {
			_ = file.Close()
			b.setError(fmt.Errorf("seek ETW segment %s: %w", cursor.File, err))
			return
		}
		reader := bufio.NewReaderSize(file, 64*1024)
		for {
			if ctx.Err() != nil {
				_ = file.Close()
				return
			}
			line, readErr := reader.ReadBytes('\n')
			if readErr == nil {
				start := cursor.Offset
				cursor.Offset += int64(len(line))
				event, at, emit, mapErr := b.mapLine([]byte(strings.TrimSpace(string(line))), cursor.File, start)
				if mapErr != nil {
					b.recordParseError()
				} else if emit && !b.emit(ctx, out, event, at) {
					_ = file.Close()
					return
				}
				cursor.EOF = false
				pendingCursorEvents++
				if err := persistCursor(false); err != nil {
					_ = file.Close()
					b.setError(err)
					return
				}
				// Drain all complete records from this segment with one open file
				// handle. The previous implementation reopened and reseeked the
				// segment for every JSONL line, which made large ETW backlogs slow
				// enough for retention to overtake the Agent.
				continue
			}
			if !errors.Is(readErr, io.EOF) {
				_ = file.Close()
				b.setError(fmt.Errorf("read ETW segment %s: %w", cursor.File, readErr))
				return
			}
			if len(line) > 0 {
				if index+1 < len(files) {
					// A newer segment proves this file is no longer being appended.
					// Drop only the unterminated tail record, account for it, and
					// continue from the next segment instead of stalling forever.
					b.recordParseError()
					cursor.File, cursor.Offset, cursor.EOF = files[index+1], 0, false
					if err := persistCursor(true); err != nil {
						_ = file.Close()
						b.setError(err)
						return
					}
					break
				}
				// The current segment may still be receiving this line; keep the
				// cursor at the previous newline and retry after the next poll.
				if !b.waitPoll(ctx) {
					_ = file.Close()
					return
				}
				break
			}
			if !cursor.EOF {
				cursor.EOF = true
				if err := persistCursor(true); err != nil {
					_ = file.Close()
					b.setError(err)
					return
				}
			}
			if index+1 < len(files) {
				cursor.File, cursor.Offset, cursor.EOF = files[index+1], 0, false
				if err := persistCursor(true); err != nil {
					_ = file.Close()
					b.setError(err)
					return
				}
				break
			}
			if !b.waitPoll(ctx) {
				_ = file.Close()
				return
			}
			break
		}
		_ = file.Close()
	}
}

func (b *Backend) eventFiles() ([]string, error) {
	entries, err := os.ReadDir(b.directory)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && strings.HasPrefix(name, "events-") && strings.HasSuffix(name, ".jsonl") {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	return files, nil
}

func (b *Backend) loadCursor() (cursorState, error) {
	data, err := os.ReadFile(b.cursorPath)
	if errors.Is(err, os.ErrNotExist) {
		return cursorState{}, nil
	}
	if err != nil {
		return cursorState{}, err
	}
	var cursor cursorState
	if err := json.Unmarshal(data, &cursor); err != nil {
		return cursorState{}, fmt.Errorf("decode ETW cursor: %w", err)
	}
	if cursor.File != "" && (filepath.Base(cursor.File) != cursor.File || !strings.HasPrefix(cursor.File, "events-") || !strings.HasSuffix(cursor.File, ".jsonl") || cursor.Offset < 0) {
		return cursorState{}, fmt.Errorf("invalid ETW cursor")
	}
	return cursor, nil
}

func (b *Backend) saveCursor(cursor cursorState) error {
	b.cursorMu.Lock()
	defer b.cursorMu.Unlock()

	dir := filepath.Dir(b.cursorPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sysarmor-etw-cursor-*.tmp")
	if err != nil {
		return fmt.Errorf("create ETW cursor temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write ETW cursor temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync ETW cursor temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close ETW cursor temporary file: %w", err)
	}
	if err := os.Rename(tmpPath, b.cursorPath); err != nil {
		firstErr := err
		for attempt := 0; attempt < 4; attempt++ {
			time.Sleep(25 * time.Millisecond)
			if retry := os.Rename(tmpPath, b.cursorPath); retry == nil {
				return nil
			}
		}
		removeErr := os.Remove(b.cursorPath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return errors.Join(firstErr, removeErr)
		}
		var retryErr error
		for attempt := 0; attempt < 4; attempt++ {
			if retryErr = os.Rename(tmpPath, b.cursorPath); retryErr == nil {
				return nil
			}
			time.Sleep(25 * time.Millisecond)
		}
		return errors.Join(firstErr, retryErr)
	}
	return nil
}

func (b *Backend) waitPoll(ctx context.Context) bool {
	timer := time.NewTimer(b.poll)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
