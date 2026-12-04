import { Button, Container, Group, Text, Title } from "@mantine/core";
import { useTranslation } from "react-i18next";
import { AuthLayout } from "@/features/auth/components/auth-layout.tsx";
import APP_ROUTE from "@/lib/app-route.ts";

export function MpassSsoNotice() {
  const { t } = useTranslation();

  return (
    <AuthLayout>
      <Container size={420} my={40}>
        <Title order={2} ta="center" fw={500} mb="md">
          {t("Sign in with mPass")}
        </Title>
        <Text ta="center" c="dimmed" mb="lg">
          {t(
            "This workspace uses mPass for sign-in. Passwords, password resets and invitation sign-ups are managed by mPass.",
          )}
        </Text>
        <Group justify="center">
          <Button component="a" href={APP_ROUTE.HOME}>
            {t("Continue")}
          </Button>
        </Group>
      </Container>
    </AuthLayout>
  );
}
