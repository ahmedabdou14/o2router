package websearch

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

var (
	rawMessageType = reflect.TypeFor[json.RawMessage]()
	anyType        = reflect.TypeFor[any]()
	byteSliceType  = reflect.TypeFor[[]byte]()
)

func TestBifrostRequestSchemaCoverage(t *testing.T) {
	t.Parallel()

	got := collectTrackedSchemaPaths(reflect.TypeFor[schemas.BifrostRequest]())
	slices.Sort(got)

	want := slices.Clone(handledSchemaPaths)
	slices.Sort(want)

	var missing, extra []string
	wantSet := make(map[string]bool, len(want))
	for _, p := range want {
		wantSet[p] = true
	}
	gotSet := make(map[string]bool, len(got))
	for _, p := range got {
		gotSet[p] = true
		if !wantSet[p] {
			missing = append(missing, p)
		}
	}
	for _, p := range want {
		if !gotSet[p] {
			extra = append(extra, p)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("BifrostRequest schema coverage drift:\n  new/unhandled paths (%d): %v\n  stale paths (%d): %v",
			len(missing), missing, len(extra), extra)
	}
}

func collectTrackedSchemaPaths(root reflect.Type) []string {
	var out []string
	seen := make(map[string]bool)
	visited := make(map[reflect.Type]bool)
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct || visited[t] {
			return
		}
		visited[t] = true

		for f := range t.Fields() {
			key := t.Name() + "." + f.Name
			if isTrackedSchemaField(f) && !seen[key] {
				seen[key] = true
				out = append(out, key)
			}
			ft := f.Type
			for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice || ft.Kind() == reflect.Array {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && strings.Contains(ft.PkgPath(), "bifrost/core/schemas") {
				walk(ft)
			}
		}
	}
	walk(root)
	return out
}

func isTrackedSchemaField(f reflect.StructField) bool {
	name := strings.ToLower(f.Name)
	ft := f.Type
	if !f.IsExported() {
		return ft == byteSliceType || ft == rawMessageType || strings.Contains(name, "raw") || strings.Contains(name, "preserved")
	}
	if ft == rawMessageType || ft == anyType {
		return true
	}
	switch {
	case strings.Contains(name, "tool"),
		strings.Contains(name, "search"),
		strings.Contains(name, "fetch"),
		strings.Contains(name, "container"),
		strings.Contains(name, "extraparams"),
		strings.Contains(name, "contextmanagement"),
		strings.Contains(name, "rawrequestbody"),
		strings.Contains(name, "mcp"),
		strings.Contains(name, "previousresponseid"),
		strings.Contains(name, "conversation"),
		strings.Contains(name, "background"),
		strings.Contains(name, "networkpolicy"),
		strings.Contains(name, "domainsecret"):
		return true
	default:
		return false
	}
}

// handledSchemaPaths is the exact audited inventory of tool, search, egress,
// container, stored-context, extra-params, raw-body, and opaque/unexported
// fields reachable from schemas.BifrostRequest in pinned Bifrost 0908e823d40e.
// Any upstream Bifrost upgrade that adds a new carrier fails TestBifrostRequestSchemaCoverage.
var handledSchemaPaths = []string{
	"BifrostBatchCancelRequest.ExtraParams",
	"BifrostBatchCancelRequest.RawRequestBody",
	"BifrostBatchCreateRequest.ExtraParams",
	"BifrostBatchCreateRequest.RawRequestBody",
	"BifrostBatchDeleteRequest.ExtraParams",
	"BifrostBatchDeleteRequest.RawRequestBody",
	"BifrostBatchListRequest.ExtraParams",
	"BifrostBatchResultsRequest.ExtraParams",
	"BifrostBatchResultsRequest.RawRequestBody",
	"BifrostBatchRetrieveRequest.ExtraParams",
	"BifrostBatchRetrieveRequest.RawRequestBody",
	"BifrostCachedContentCreateRequest.ExtraParams",
	"BifrostCachedContentCreateRequest.RawRequestBody",
	"BifrostCachedContentCreateRequest.SystemInstruction",
	"BifrostCachedContentCreateRequest.ToolConfig",
	"BifrostCachedContentCreateRequest.Tools",
	"BifrostCachedContentDeleteRequest.ExtraParams",
	"BifrostCachedContentDeleteRequest.RawRequestBody",
	"BifrostCachedContentListRequest.ExtraParams",
	"BifrostCachedContentListRequest.RawRequestBody",
	"BifrostCachedContentRetrieveRequest.ExtraParams",
	"BifrostCachedContentRetrieveRequest.RawRequestBody",
	"BifrostCachedContentUpdateRequest.ExtraParams",
	"BifrostCachedContentUpdateRequest.RawRequestBody",
	"BifrostChatRequest.CustomToolNames",
	"BifrostChatRequest.RawRequestBody",
	"BifrostCompactionRequest.ExtraParams",
	"BifrostCompactionRequest.PreviousResponseID",
	"BifrostCompactionRequest.RawRequestBody",
	"BifrostContainerCreateRequest.ExtraParams",
	"BifrostContainerDeleteRequest.ContainerID",
	"BifrostContainerDeleteRequest.ExtraParams",
	"BifrostContainerFileContentRequest.ContainerID",
	"BifrostContainerFileContentRequest.ExtraParams",
	"BifrostContainerFileCreateRequest.ContainerID",
	"BifrostContainerFileCreateRequest.ExtraParams",
	"BifrostContainerFileDeleteRequest.ContainerID",
	"BifrostContainerFileDeleteRequest.ExtraParams",
	"BifrostContainerFileListRequest.ContainerID",
	"BifrostContainerFileListRequest.ExtraParams",
	"BifrostContainerFileRetrieveRequest.ContainerID",
	"BifrostContainerFileRetrieveRequest.ExtraParams",
	"BifrostContainerListRequest.ExtraParams",
	"BifrostContainerRetrieveRequest.ContainerID",
	"BifrostContainerRetrieveRequest.ExtraParams",
	"BifrostDecisionRequest.ExtraParams",
	"BifrostDecisionRequest.RawRequestBody",
	"BifrostEmbeddingRequest.RawRequestBody",
	"BifrostFileContentRequest.ExtraParams",
	"BifrostFileContentRequest.RawRequestBody",
	"BifrostFileDeleteRequest.ExtraParams",
	"BifrostFileDeleteRequest.RawRequestBody",
	"BifrostFileListRequest.ExtraParams",
	"BifrostFileListRequest.RawRequestBody",
	"BifrostFileRetrieveRequest.ExtraParams",
	"BifrostFileRetrieveRequest.RawRequestBody",
	"BifrostFileUploadRequest.ExtraParams",
	"BifrostImageEditRequest.RawRequestBody",
	"BifrostImageGenerationRequest.RawRequestBody",
	"BifrostImageVariationRequest.RawRequestBody",
	"BifrostListModelsRequest.ExtraParams",
	"BifrostOCRRequest.RawRequestBody",
	"BifrostRequest.ContainerCreateRequest",
	"BifrostRequest.ContainerDeleteRequest",
	"BifrostRequest.ContainerFileContentRequest",
	"BifrostRequest.ContainerFileCreateRequest",
	"BifrostRequest.ContainerFileDeleteRequest",
	"BifrostRequest.ContainerFileListRequest",
	"BifrostRequest.ContainerFileRetrieveRequest",
	"BifrostRequest.ContainerListRequest",
	"BifrostRequest.ContainerRetrieveRequest",
	"BifrostRerankRequest.RawRequestBody",
	"BifrostResponsesCancelRequest.RawRequestBody",
	"BifrostResponsesDeleteRequest.RawRequestBody",
	"BifrostResponsesInputItemsRequest.RawRequestBody",
	"BifrostResponsesRequest.CustomToolNames",
	"BifrostResponsesRequest.NamespaceToolAliases",
	"BifrostResponsesRequest.PlaintextToolArgs",
	"BifrostResponsesRequest.RawRequestBody",
	"BifrostResponsesRetrieveRequest.RawRequestBody",
	"BifrostSpeechRequest.RawRequestBody",
	"BifrostTextCompletionRequest.RawRequestBody",
	"BifrostTranscriptionRequest.RawRequestBody",
	"BifrostVideoDownloadRequest.ExtraParams",
	"BifrostVideoEditRequest.RawRequestBody",
	"BifrostVideoGenerationRequest.RawRequestBody",
	"BifrostVideoRemixRequest.ExtraParams",
	"BifrostVideoRemixRequest.RawRequestBody",
	"ChatAssistantMessage.Context",
	"ChatAssistantMessage.ToolCalls",
	"ChatAssistantMessageToolCall.ExtraContent",
	"ChatContainer.ContainerObject",
	"ChatContainer.ContainerStr",
	"ChatInputFile.FileContent",
	"ChatMessage.ChatToolMessage",
	"ChatParameters.Container",
	"ChatParameters.ContextManagement",
	"ChatParameters.ExtraParams",
	"ChatParameters.IncludeServerSideToolInvocations",
	"ChatParameters.MCPServers",
	"ChatParameters.ParallelToolCalls",
	"ChatParameters.ToolChoice",
	"ChatParameters.Tools",
	"ChatParameters.WebSearchOptions",
	"ChatPrediction.Content",
	"ChatTool.MCP",
	"ChatTool.MCPServerName",
	"ChatTool.serialized",
	"ChatToolChoice.ChatToolChoiceStr",
	"ChatToolChoice.ChatToolChoiceStruct",
	"ChatToolChoiceAllowedTools.Tools",
	"ChatToolChoiceStruct.AllowedTools",
	"ChatToolInputExample.Input",
	"ChatToolMessage.ToolCallID",
	"ChatWebSearchOptions.SearchContextSize",
	"DecisionData.Structured",
	"DecisionInput.Structured",
	"DecisionText.Structured",
	"EmbeddingParameters.ExtraParams",
	"ImageEditParameters.Background",
	"ImageEditParameters.ExtraParams",
	"ImageGenerationParameters.Background",
	"ImageGenerationParameters.ExtraParams",
	"ImageVariationParameters.ExtraParams",
	"MCPToolMetadata.Meta",
	"MCPToolMetadata.OutputSchema",
	"OCRParameters.ExtraParams",
	"RerankParameters.ExtraParams",
	"ResponsesCodeExecutionCall.ContainerExpiresAt",
	"ResponsesCodeExecutionCall.ToolName",
	"ResponsesCodeInterpreterToolCall.ContainerID",
	"ResponsesImageGenerationCall.Background",
	"ResponsesInputMessageContentBlockFile.FileContent",
	"ResponsesMCPListTools.Tools",
	"ResponsesMessage.AdditionalTools",
	"ResponsesMessage.Author",
	"ResponsesMessage.ProviderNativeParts",
	"ResponsesMessage.Recipient",
	"ResponsesMessage.ResponsesToolMessage",
	"ResponsesMessage.ToolSearchOutputTools",
	"ResponsesMessage.rawPreserved",
	"ResponsesMessageContentBlock.ToolChange",
	"ResponsesMessageContentBlock.ToolName",
	"ResponsesOutputMessageContentCompaction.ToolChanges",
	"ResponsesOutputMessageContentTextAnnotation.ContainerID",
	"ResponsesParameters.Background",
	"ResponsesParameters.BackgroundOptions",
	"ResponsesParameters.ContextManagement",
	"ResponsesParameters.Conversation",
	"ResponsesParameters.ExtraParams",
	"ResponsesParameters.IncludeServerSideToolInvocations",
	"ResponsesParameters.MaxToolCalls",
	"ResponsesParameters.ParallelToolCalls",
	"ResponsesParameters.PreviousResponseID",
	"ResponsesParameters.ToolChoice",
	"ResponsesParameters.Tools",
	"ResponsesResponseConversation.ResponsesResponseConversationStr",
	"ResponsesResponseConversation.ResponsesResponseConversationStruct",
	"ResponsesShellCallEnvironment.ContainerID",
	"ResponsesTextConfigFormatJSONSchema.Default",
	"ResponsesTool.ResponsesToolAdvisor",
	"ResponsesTool.ResponsesToolCodeInterpreter",
	"ResponsesTool.ResponsesToolComputerUsePreview",
	"ResponsesTool.ResponsesToolCustom",
	"ResponsesTool.ResponsesToolFileSearch",
	"ResponsesTool.ResponsesToolFunction",
	"ResponsesTool.ResponsesToolImageGeneration",
	"ResponsesTool.ResponsesToolLocalShell",
	"ResponsesTool.ResponsesToolMCP",
	"ResponsesTool.ResponsesToolNamespace",
	"ResponsesTool.ResponsesToolShell",
	"ResponsesTool.ResponsesToolToolSearch",
	"ResponsesTool.ResponsesToolWebFetch",
	"ResponsesTool.ResponsesToolWebSearch",
	"ResponsesTool.ResponsesToolWebSearchPreview",
	"ResponsesTool.ResponsesToolXSearch",
	"ResponsesToolCaller.ToolID",
	"ResponsesToolChoice.ResponsesToolChoiceStr",
	"ResponsesToolChoice.ResponsesToolChoiceStruct",
	"ResponsesToolChoiceStruct.Tools",
	"ResponsesToolCodeInterpreter.Container",
	"ResponsesToolFileSearchComparisonFilter.Value",
	"ResponsesToolFileSearchFilter.ResponsesToolFileSearchComparisonFilter",
	"ResponsesToolFileSearchFilter.ResponsesToolFileSearchCompoundFilter",
	"ResponsesToolImageGeneration.Background",
	"ResponsesToolMCP.AllowedTools",
	"ResponsesToolMCP.ToolConfigs",
	"ResponsesToolMCPAllowedTools.ToolNames",
	"ResponsesToolMCPAllowedToolsApprovalFilter.ToolNames",
	"ResponsesToolMCPAllowedToolsFilter.ToolNames",
	"ResponsesToolMessage.ResponsesCodeInterpreterToolCall",
	"ResponsesToolMessage.ResponsesComputerToolCall",
	"ResponsesToolMessage.ResponsesComputerToolCallOutput",
	"ResponsesToolMessage.ResponsesCustomToolCall",
	"ResponsesToolMessage.ResponsesFileSearchToolCall",
	"ResponsesToolMessage.ResponsesMCPApprovalResponse",
	"ResponsesToolMessage.ResponsesMCPListTools",
	"ResponsesToolMessage.ResponsesToolSearchCall",
	"ResponsesToolMessage.ResponsesWebFetchCall",
	"ResponsesToolMessage.ToolsetName",
	"ResponsesToolMessageActionStruct.ResponsesComputerToolCallAction",
	"ResponsesToolMessageActionStruct.ResponsesLocalShellToolCallAction",
	"ResponsesToolMessageActionStruct.ResponsesMCPApprovalRequestAction",
	"ResponsesToolMessageActionStruct.ResponsesShellToolCallAction",
	"ResponsesToolMessageActionStruct.ResponsesToolCallActionStr",
	"ResponsesToolMessageActionStruct.ResponsesWebFetchToolCallAction",
	"ResponsesToolMessageActionStruct.ResponsesWebSearchToolCallAction",
	"ResponsesToolMessageError.ResponsesToolMessageErrorStr",
	"ResponsesToolMessageError.ResponsesToolMessageErrorStruct",
	"ResponsesToolMessageErrorStruct.Content",
	"ResponsesToolMessageOutputStruct.ResponsesComputerToolCallOutput",
	"ResponsesToolMessageOutputStruct.ResponsesFunctionToolCallOutputBlocks",
	"ResponsesToolMessageOutputStruct.ResponsesToolCallOutputStr",
	"ResponsesToolNamespace.Tools",
	"ResponsesToolSearchCall.ToolReferences",
	"ResponsesToolShellEnvironment.ContainerID",
	"ResponsesToolShellEnvironment.NetworkPolicy",
	"ResponsesToolShellNetworkPolicy.DomainSecrets",
	"ResponsesToolWebSearch.SearchContentTypes",
	"ResponsesToolWebSearch.SearchContextSize",
	"ResponsesToolWebSearchPreview.SearchContextSize",
	"SpeechParameters.ExtraParams",
	"TextCompletionParameters.ExtraParams",
	"ToolFunctionParameters.Default",
	"TranscriptionParameters.ExtraParams",
	"TranscriptionParameters.WebhookMetadata",
	"VideoEditParameters.ExtraParams",
	"VideoGenerationParameters.ExtraParams",
}
