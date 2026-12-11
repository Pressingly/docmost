// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type {
  ITemplate,
  TemplateVariableValues,
} from "@/ee/template/types/template.types";

export type TemplatePickerModalProps = {
  opened: boolean;
  onClose: () => void;
  initialSpaceId?: string;
  onUse?: (
    template: ITemplate,
    variableValues?: TemplateVariableValues,
  ) => Promise<boolean>;
};

export default function TemplatePickerModal(
  _props: TemplatePickerModalProps,
): null {
  return null;
}
