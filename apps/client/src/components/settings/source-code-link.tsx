import { Anchor } from "@mantine/core";
import { useTranslation } from "react-i18next";
import classes from "@/components/settings/settings.module.css";

export const SOURCE_CODE_URL = "https://github.com/Pressingly/docmost";

export function SourceCodeLink() {
  const { t } = useTranslation();

  return (
    <div className={classes.text}>
      <Anchor
        href={SOURCE_CODE_URL}
        target="_blank"
        rel="noopener noreferrer"
        size="sm"
        c="dimmed"
      >
        {t("Source code")}
      </Anchor>
    </div>
  );
}
