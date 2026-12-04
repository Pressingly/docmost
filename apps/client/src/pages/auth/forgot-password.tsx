import { isMpassHeaderSso } from "@/lib/config.ts";
import { MpassSsoNotice } from "@/features/auth/mpass/mpass-sso-notice.tsx";
import { ForgotPasswordForm } from "@/features/auth/components/forgot-password-form";
import { DocumentTitle } from "@/components/ui/document-title.tsx";

export default function ForgotPassword() {
    if (isMpassHeaderSso()) return <MpassSsoNotice />;

    return (
        <>
            <DocumentTitle title="Forgot Password" />
            <ForgotPasswordForm />
        </>
    );
}
