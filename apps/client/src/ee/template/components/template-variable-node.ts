// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { TemplateVariableNode } from "@docmost/editor-ext";

declare module "@tiptap/core" {
  interface Commands<ReturnType> {
    editableTemplateVariable: {
      insertTemplateVariable: () => ReturnType;
    };
  }
}

export const EditableTemplateVariable = TemplateVariableNode.extend({
  addCommands() {
    return {
      insertTemplateVariable: () => () => false,
    };
  },
});
