package translator

import (
	"encoding/json"
	"testing"

	"codearts2api/internal/protocol"
)

func TestAnthropicThinkingAndToolMapping(t *testing.T) {
	// 1. thinking: disabled must survive Anthropic -> OpenAI -> PrepareCodeArtsChatBody without being overridden to enabled
	rawDisabled := []byte(`{
		"model":"codearts/GLM-5.2",
		"max_tokens":99999,
		"thinking":{"type":"disabled"},
		"messages":[
			{"role":"user","content":"hi"},
			{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"get_weather","input":{"city":"BJ"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"sunny"}]}
		]
	}`)
	oaiBody, model, stream, err := AnthropicToOpenAIRequest(rawDisabled)
	if err != nil {
		t.Fatalf("AnthropicToOpenAIRequest: %v", err)
	}
	if model != "codearts/GLM-5.2" || stream {
		t.Fatalf("unexpected model=%q stream=%v", model, stream)
	}
	caClient := protocol.NewCodeArtsClient(nil, protocol.OAuthCredential{Channel: protocol.ChannelCodeArts}, nil)
	prep, err := caClient.NormalizeChatRequest(oaiBody, "")
	if err != nil {
		t.Fatalf("NormalizeChatRequest: %v", err)
	}
	think, _ := prep.Payload["thinking"].(map[string]any)
	if think == nil || think["type"] != "disabled" {
		t.Fatalf("expected thinking.type=disabled preserved, got %#v", prep.Payload["thinking"])
	}
	if maxTok, _ := prep.Payload["max_tokens"].(int); maxTok != protocol.MaxOutputTokens {
		if maxTokF, _ := prep.Payload["max_tokens"].(float64); int(maxTokF) != protocol.MaxOutputTokens {
			t.Fatalf("expected max_tokens clamped to %d, got %#v", protocol.MaxOutputTokens, prep.Payload["max_tokens"])
		}
	}
	streamOpts, _ := prep.Payload["stream_options"].(map[string]any)
	if streamOpts == nil || streamOpts["include_usage"] != true {
		t.Fatalf("expected stream_options.include_usage=true injected, got %#v", prep.Payload["stream_options"])
	}

	// 2. thinking: enabled with budget_tokens
	rawEnabled := []byte(`{"model":"GLM-5.2","thinking":{"type":"enabled","budget_tokens":4096},"messages":[{"role":"user","content":"solve"}]}`)
	oai2, _, _, err := AnthropicToOpenAIRequest(rawEnabled)
	if err != nil {
		t.Fatalf("AnthropicToOpenAIRequest enabled: %v", err)
	}
	var parsed map[string]any
	_ = json.Unmarshal(oai2, &parsed)
	tObj, _ := parsed["thinking"].(map[string]any)
	if tObj == nil || tObj["type"] != "enabled" || tObj["budget_tokens"] != float64(4096) {
		t.Fatalf("expected thinking enabled + budget_tokens=4096, got %#v", parsed["thinking"])
	}
}

func TestResponsesReasoningEffortMapping(t *testing.T) {
	raw := []byte(`{
		"model":"GLM-5.2",
		"input":"explain",
		"reasoning":{"effort":"high"},
		"max_output_tokens":8192
	}`)
	oaiBody, model, stream, err := ResponsesToOpenAIRequest(raw)
	if err != nil {
		t.Fatalf("ResponsesToOpenAIRequest: %v", err)
	}
	if model != "GLM-5.2" || stream {
		t.Fatalf("unexpected model=%q stream=%v", model, stream)
	}
	var parsed map[string]any
	_ = json.Unmarshal(oaiBody, &parsed)
	if parsed["reasoning_effort"] != "high" {
		t.Fatalf("expected reasoning_effort=high, got %#v", parsed["reasoning_effort"])
	}
	if parsed["max_tokens"] != float64(8192) {
		t.Fatalf("expected max_tokens=8192, got %#v", parsed["max_tokens"])
	}
}
