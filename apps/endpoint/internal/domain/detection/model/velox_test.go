package model

import (
	"math"
	"testing"

	domainprocess "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/process"
)

func veloxTestBundle() Bundle {
	return Bundle{
		ModelRef: "model:process-profile-velox", ModelVersion: "1", ModelDigest: "sha256:test",
		FeatureSchema: FeatureSchemaV4, PreprocessorVersion: "process-profile-v1", Threshold: 0.5,
		Embedding: Embedding{
			Dimension: 1, MinN: 3, MaxN: 3, BucketCount: 4,
			Tokens: []TokenVector{{Token: "bash", Vector: []float32{1}}},
		},
		Rarity:        Rarity{DefaultFile: 1, DefaultNetwork: 1},
		Novelty:       Novelty{Scale: 0},
		BehaviorVocab: []string{"file.read", "process.exec"},
		Velox: Velox{
			InputDimension: 2, OutputDimension: 2,
			Weights: []float32{1, 0, 0, 1}, Bias: []float32{0, 0},
		},
		Stability: Stability{Default: 1},
	}
}

func TestVeloxScoreUsesBehaviourCrossEntropy(t *testing.T) {
	detector, err := NewDetector(veloxTestBundle())
	if err != nil {
		t.Fatal(err)
	}
	profile := domainprocess.Snapshot{
		Binary:         "/bin/bash",
		BehaviorCounts: map[string]uint64{"process.exec": 3, "file.read": 1},
	}
	score := detector.Score(profile)
	want := float32(0.75 + math.Log(1+math.Exp(-1)))
	if math.Abs(float64(score-want)) > 1e-4 {
		t.Fatalf("score = %v, want %v", score, want)
	}
}

func TestVeloxDetectorEmitsFeatureSchemaV4Candidate(t *testing.T) {
	detector, err := NewDetector(veloxTestBundle())
	if err != nil {
		t.Fatal(err)
	}
	profile := domainprocess.Snapshot{
		StableID: "proc-a", Binary: "/bin/bash", Revision: 1, State: domainprocess.StateActive,
		EventRefs: []string{"event-a"}, BehaviorCounts: map[string]uint64{"process.exec": 3, "file.read": 1},
	}
	candidates := detector.Process(profile)
	if len(candidates) != 1 {
		t.Fatalf("candidates = %+v", candidates)
	}
	candidate := candidates[0]
	if candidate.FeatureSchema != FeatureSchemaV4 {
		t.Fatalf("feature schema = %q, want %q", candidate.FeatureSchema, FeatureSchemaV4)
	}
	if candidate.ModelRef != "model:process-profile-velox" {
		t.Fatalf("model ref = %q, want model:process-profile-velox", candidate.ModelRef)
	}
}

func TestVeloxScoreWithoutBehaviourIsZero(t *testing.T) {
	detector, err := NewDetector(veloxTestBundle())
	if err != nil {
		t.Fatal(err)
	}
	if score := detector.Score(domainprocess.Snapshot{Binary: "/bin/bash"}); score != 0 {
		t.Fatalf("empty behaviour score = %v, want 0", score)
	}
}