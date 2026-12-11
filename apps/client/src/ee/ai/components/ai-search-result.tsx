// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type {
  AiSearchResponse,
  AiSearchSource,
} from "@/ee/ai/hooks/use-ai-search.ts";

export function AiSearchResult(_props: {
  result: AiSearchResponse | undefined;
  isLoading: boolean;
  streamingAnswer: string;
  streamingSources: AiSearchSource[];
}): null {
  return null;
}
