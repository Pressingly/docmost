// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type {
  ChatAttachment,
  PageMention,
} from "@/ee/ai-chat/types/ai-chat.types";

export type ChatInputProps = {
  isStreaming: boolean;
  onSend: (
    content: string,
    mentions: PageMention[],
    attachments: ChatAttachment[],
  ) => void;
  onStop: () => void;
  placeholder?: string;
  autofocus?: boolean;
};

export default function ChatInput(_props: ChatInputProps): null {
  return null;
}
