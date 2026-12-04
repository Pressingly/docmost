// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export interface ITemplate {
  id: string;
  title?: string;
  content?: unknown;
}

export type TemplateVariableValues = Record<string, string>;
