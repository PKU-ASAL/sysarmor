package sqlite

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	dataplanev1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/dataplane/v1"
)

func TestIncompleteTailHandlingDoesNotSwallowReadFailure(t *testing.T) {
	cause := errors.New("read failure")
	if _, err := handleIncompleteTail(nil, 0, tailIgnore, nil, cause); !errors.Is(err, cause) {
		t.Fatalf("tailIgnore error = %v, want %v", err, cause)
	}
}

func TestOpenSegmentReaderAllowsRenameDuringTailRead(t *testing.T) {
	directory := t.TempDir()
	openPath := filepath.Join(directory, "0000000000000001.open")
	sealedPath := filepath.Join(directory, "0000000000000001.seg")
	if err := os.WriteFile(openPath, []byte("segment"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := openSegmentReadFile(openPath, os.O_RDONLY, tailIgnore)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := os.Rename(openPath, sealedPath); err != nil {
		t.Fatalf("rename segment while reader is open: %v", err)
	}
}

func TestSegmentAppendRotateAndReadRoundTrip(t *testing.T) {
	root := t.TempDir()
	store, err := Open(t.Context(), Options{RootDir: root, SegmentSize: 180})
	if err != nil {
		t.Fatal(err)
	}
	for sequence := uint64(1); sequence <= 3; sequence++ {
		if _, err := store.AppendBatch(t.Context(), testBatch(sequence)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(root, "spool", "*.seg"))
	if err != nil || len(files) < 2 {
		t.Fatalf("segments=%v err=%v", files, err)
	}
	store = openStore(t, root)
	defer store.Close()
	batches, err := store.ReadBatches(t.Context(), ReadOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 3 || batches[0].Batch.GetHeader().GetBatchId() != "batch-1" || batches[2].Batch.GetHeader().GetBatchId() != "batch-3" {
		t.Fatalf("batches=%+v", batches)
	}
}

func TestReadBatchesContinuesAfterCheckpointBeyondFirstPage(t *testing.T) {
	root := t.TempDir()
	store := openStore(t, root)
	defer store.Close()
	for i := 1; i <= 1105; i++ {
		batch := &dataplanev1.DataBatch{SchemaVersion: "v1", Header: &dataplanev1.BatchHeader{
			BatchId: fmt.Sprintf("page-%04d", i), EventSeqStart: uint64(i), EventSeqEnd: uint64(i),
		}}
		if _, err := store.AppendBatch(t.Context(), batch); err != nil {
			t.Fatal(err)
		}
	}
	firstPage, err := store.ReadBatches(t.Context(), ReadOptions{Limit: 1000})
	if err != nil || len(firstPage) != 1000 {
		t.Fatalf("first page length=%d err=%v", len(firstPage), err)
	}
	checkpoint := firstPage[len(firstPage)-1].Position
	secondPage, err := store.ReadBatches(t.Context(), ReadOptions{Limit: 1000, AfterPosition: &checkpoint})
	if err != nil || len(secondPage) != 105 {
		t.Fatalf("second page length=%d err=%v", len(secondPage), err)
	}
	if got := secondPage[0].Batch.GetHeader().GetBatchId(); got != "page-1001" {
		t.Fatalf("second page starts with %q, want page-1001", got)
	}
	if got := secondPage[len(secondPage)-1].Batch.GetHeader().GetBatchId(); got != "page-1105" {
		t.Fatalf("second page ends with %q, want page-1105", got)
	}
}

func TestRecoveryTruncatesIncompleteTail(t *testing.T) {
	root := t.TempDir()
	store := openStore(t, root)
	if _, err := store.AppendBatch(t.Context(), testBatch(1)); err != nil {
		t.Fatal(err)
	}
	openFiles, _ := filepath.Glob(filepath.Join(root, "spool", "*.open"))
	if len(openFiles) != 1 {
		t.Fatalf("open files=%v", openFiles)
	}
	before, _ := os.Stat(openFiles[0])
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(openFiles[0], os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0, 0, 0, 100, 1, 2, 3})
	_ = f.Close()
	store = openStore(t, root)
	defer store.Close()
	after, _ := os.Stat(openFiles[0])
	if after.Size() != before.Size() {
		t.Fatalf("recovered size=%d want=%d", after.Size(), before.Size())
	}
	batches, err := store.ReadBatches(t.Context(), ReadOptions{Limit: 10})
	if err != nil || len(batches) != 1 {
		t.Fatalf("batches=%d err=%v", len(batches), err)
	}
}

func TestReadBatchesToleratesIncompleteOpenSegmentTail(t *testing.T) {
	root := t.TempDir()
	store := openStore(t, root)
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.AppendBatch(t.Context(), testBatch(1)); err != nil {
		t.Fatal(err)
	}
	openFiles, err := filepath.Glob(filepath.Join(root, "spool", "*.open"))
	if err != nil || len(openFiles) != 1 {
		t.Fatalf("open files=%v err=%v", openFiles, err)
	}
	file, err := os.OpenFile(openFiles[0], os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte{0, 0, 0, 100, 1, 2, 3}); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(openFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	batches, err := store.ReadBatches(t.Context(), ReadOptions{Limit: 10})
	if err != nil || len(batches) != 1 || batches[0].Batch.GetHeader().GetBatchId() != "batch-1" {
		t.Fatalf("batches=%v err=%v", batches, err)
	}
	after, err := os.Stat(openFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("live read changed open segment size from %d to %d", before.Size(), after.Size())
	}
}

func TestRecoveryContinuesExistingOpenSegment(t *testing.T) {
	root := t.TempDir()
	store := openStore(t, root)
	if _, err := store.AppendBatch(t.Context(), testBatch(1)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openStore(t, root)
	if _, err := store.AppendBatch(t.Context(), testBatch(2)); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	openFiles, _ := filepath.Glob(filepath.Join(root, "spool", "*.open"))
	if len(openFiles) != 1 {
		t.Fatalf("open files=%v", openFiles)
	}
	batches, err := store.ReadBatches(t.Context(), ReadOptions{Limit: 10})
	if err != nil || len(batches) != 2 {
		t.Fatalf("batches=%d err=%v", len(batches), err)
	}
}

func testBatch(sequence uint64) *dataplanev1.DataBatch {
	return &dataplanev1.DataBatch{SchemaVersion: "v1", Header: &dataplanev1.BatchHeader{BatchId: "batch-" + string(rune('0'+sequence)), EventSeqStart: sequence, EventSeqEnd: sequence}}
}
