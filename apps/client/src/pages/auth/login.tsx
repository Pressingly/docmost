import { isMpassHeaderSso } from "@/lib/config.ts";
import { MpassSsoNotice } from "@/features/auth/mpass/mpass-sso-notice.tsx";
import { LoginForm } from "@/features/auth/components/login-form";
import { useTranslation } from "react-i18next";
import { DocumentTitle } from "@/components/ui/document-title.tsx";

export default function LoginPage() {
  const { t } = useTranslation();

  if (isMpassHeaderSso()) return <MpassSsoNotice />;

  return (
    <>
      <DocumentTitle title={t("Login")} />
      <LoginForm />
    </>
  );
}
