package model

import "math"

type compiledEmbedding struct {
	dimension, minN, maxN, bucketCount int
	noveltyScale                       float32
	tokens                             map[string][]float32
	subwords                           map[uint32][]float32
}

func compileEmbedding(embedding Embedding, noveltyScale float32) compiledEmbedding {
	compiled := compiledEmbedding{
		dimension: embedding.Dimension, minN: embedding.MinN, maxN: embedding.MaxN, bucketCount: embedding.BucketCount, noveltyScale: noveltyScale,
		tokens: make(map[string][]float32, len(embedding.Tokens)), subwords: make(map[uint32][]float32, len(embedding.Subwords)),
	}
	for _, token := range embedding.Tokens {
		compiled.tokens[token.Token] = token.Vector
	}
	for _, subword := range embedding.Subwords {
		compiled.subwords[subword.Bucket] = subword.Vector
	}
	return compiled
}

func processVector(features []featureSentence, embedding compiledEmbedding) []float32 {
	result := make([]float32, embedding.dimension)
	novelty := 0
	for _, feature := range features {
		for _, token := range feature.tokens {
			if _, ok := embedding.tokens[token]; !ok {
				novelty++
			}
		}
		vector := sentenceVector(feature.tokens, embedding)
		for index, value := range vector {
			result[index] += value * feature.weight
		}
	}
	return append(result, float32(novelty)*embedding.noveltyScale)
}

func sentenceVector(tokens []string, embedding compiledEmbedding) []float32 {
	result := make([]float32, embedding.dimension)
	count := 0
	for _, token := range tokens {
		vector, ok := tokenVector(token, embedding)
		if !ok {
			continue
		}
		addVector(result, vector)
		count++
	}
	if count > 0 {
		for index := range result {
			result[index] /= float32(count)
		}
	}
	return result
}

func tokenVector(token string, embedding compiledEmbedding) ([]float32, bool) {
	result := make([]float32, embedding.dimension)
	count := 0
	if vector, ok := embedding.tokens[token]; ok {
		addVector(result, vector)
		count++
	}
	wrapped := []rune("<" + token + ">")
	for size := embedding.minN; size <= embedding.maxN; size++ {
		for start := 0; start+size <= len(wrapped); start++ {
			bucket := fnv1a(string(wrapped[start:start+size])) % uint32(embedding.bucketCount)
			if vector, ok := embedding.subwords[bucket]; ok {
				addVector(result, vector)
				count++
			}
		}
	}
	if count == 0 {
		return nil, false
	}
	for index := range result {
		result[index] /= float32(count)
	}
	return result, true
}

func addVector(target, source []float32) {
	for index, value := range source {
		target[index] += value
	}
}

func fnv1a(value string) uint32 {
	result := uint32(2166136261)
	for _, current := range []byte(value) {
		result = (result ^ uint32(current)) * 16777619
	}
	return result
}

func reconstruct(input []float32, vae VAE) []float32 {
	hidden := dense(input, vae.EncoderWeights, vae.EncoderBias, vae.HiddenDimension, true)
	mean := dense(hidden, vae.MeanWeights, vae.MeanBias, vae.LatentDimension, false)
	decoded := dense(mean, vae.DecoderWeights, vae.DecoderBias, vae.HiddenDimension, true)
	return dense(decoded, vae.OutputWeights, vae.OutputBias, vae.InputDimension, false)
}

func dense(input, weights, bias []float32, outputDimension int, relu bool) []float32 {
	result := make([]float32, outputDimension)
	for row := 0; row < outputDimension; row++ {
		value := bias[row]
		for column, inputValue := range input {
			value += weights[row*len(input)+column] * inputValue
		}
		if relu && value < 0 {
			value = 0
		}
		result[row] = value
	}
	return result
}

func reconstructionError(input, output []float32) float32 {
	var total float32
	for index, value := range input {
		difference := value - output[index]
		total += difference * difference
	}
	return total / float32(len(input))
}

func behaviorLogits(vector []float32, velox Velox) []float32 {
	logits := make([]float32, velox.OutputDimension)
	for out := 0; out < velox.OutputDimension; out++ {
		value := velox.Bias[out]
		for column, current := range vector {
			value += velox.Weights[out*len(vector)+column] * current
		}
		logits[out] = value
	}
	return logits
}

func crossEntropy(target []float32, logits []float32) float32 {
	maximum := logits[0]
	for _, value := range logits[1:] {
		if value > maximum {
			maximum = value
		}
	}
	var expSum float32
	for _, value := range logits {
		expSum += float32(math.Exp(float64(value - maximum)))
	}
	logSumExp := maximum + float32(math.Log(float64(expSum)))
	var weighted float32
	for index, probability := range target {
		weighted += probability * logits[index]
	}
	return logSumExp - weighted
}

func finite(value float32) bool {
	return !math.IsNaN(float64(value)) && !math.IsInf(float64(value), 0)
}
