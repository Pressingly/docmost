// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { Editor } from "@tiptap/core";
import type { ITemplate } from "@/ee/template/types/template.types";

export function applyTemplateToPage(
  _editor: Editor,
  _titleEditor: Editor,
  _template: ITemplate,
): boolean {
  return false;
}
