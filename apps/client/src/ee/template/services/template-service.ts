// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type {
  ITemplate,
  TemplateVariableValues,
} from "@/ee/template/types/template.types";
import { notAvailable } from "@/ee/stub-utils.ts";

export function applyTemplate(_input: {
  template: ITemplate;
  pageId: string;
  variableValues?: TemplateVariableValues;
}): Promise<ITemplate> {
  return notAvailable<ITemplate>();
}
