import { useForm } from "@inertiajs/react";
import type { FormEvent } from "react";
import AuthLayout from "./components/AuthLayout";
import Button from "./components/Button";
import Field from "./components/Field";
import TextLink from "./components/TextLink";
import { useFocusOnError } from "./components/useFocusOnError";
import { useTranslator } from "./components/useTranslator";

interface Props {
    logoutUrl: string | null;
    reason: string | null;
    status: string | null;
    endpoints: { submit: string };
}

export default function ChangePassword({
    logoutUrl,
    reason,
    status,
    endpoints,
}: Props) {
    const t = useTranslator();
    const [formRef, focusOnError] = useFocusOnError();

    const { data, setData, post, processing, errors, reset } = useForm({
        password: "",
        password_confirmation: "",
    });

    function submit(event: FormEvent) {
        event.preventDefault();
        post(endpoints.submit, {
            onError: focusOnError,
            onFinish: () => reset("password", "password_confirmation"),
        });
    }

    return (
        <AuthLayout
            title={t("Change your password")}
            description={
                reason === "compromised"
                    ? t(
                          "Your password appeared in a data breach of another website. Choose a new one to continue.",
                      )
                    : reason === "expired"
                      ? t(
                            "Your password expired. Choose a new one to continue.",
                        )
                      : t(
                            "You need to choose a new password before continuing.",
                        )
            }
            status={status}
            footer={
                logoutUrl && (
                    <TextLink
                        href={logoutUrl}
                        method="post"
                        as="button"
                        type="button"
                    >
                        {t("Log out")}
                    </TextLink>
                )
            }
        >
            <form ref={formRef} className="space-y-4" onSubmit={submit}>
                <Field
                    name="password"
                    label={t("New password")}
                    type="password"
                    autoComplete="new-password"
                    value={data.password}
                    onChange={(value) => setData("password", value)}
                    error={errors.password}
                    autoFocus
                />

                <Field
                    name="password_confirmation"
                    label={t("Confirm new password")}
                    type="password"
                    autoComplete="new-password"
                    value={data.password_confirmation}
                    onChange={(value) =>
                        setData("password_confirmation", value)
                    }
                    error={errors.password_confirmation}
                />

                <Button type="submit" full processing={processing}>
                    {t("Change password")}
                </Button>
            </form>
        </AuthLayout>
    );
}
