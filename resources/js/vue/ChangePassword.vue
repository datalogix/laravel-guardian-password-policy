<script setup lang="ts">
import { useForm } from "@inertiajs/vue3";
import AuthLayout from "./components/AuthLayout.vue";
import Button from "./components/Button.vue";
import Field from "./components/Field.vue";
import TextLink from "./components/TextLink.vue";
import { useFocusOnError } from "./components/useFocusOnError";
import { useTranslator } from "./components/useTranslator";

const t = useTranslator();
const focusOnError = useFocusOnError();

const props = defineProps<{
    logoutUrl: string | null;
    reason: string | null;
    status: string | null;
    endpoints: { submit: string };
}>();

const form = useForm({ password: "", password_confirmation: "" });

function submit() {
    form.post(props.endpoints.submit, {
        onError: focusOnError,
        onFinish: () => form.reset("password", "password_confirmation"),
    });
}
</script>

<template>
    <AuthLayout
        :title="t('Change your password')"
        :description="
            reason === 'compromised'
                ? t(
                      'Your password appeared in a data breach of another website. Choose a new one to continue.',
                  )
                : reason === 'expired'
                  ? t('Your password expired. Choose a new one to continue.')
                  : t('You need to choose a new password before continuing.')
        "
        :status="status"
    >
        <form ref="formElement" class="space-y-4" @submit.prevent="submit">
            <Field
                v-model="form.password"
                name="password"
                :label="t('New password')"
                type="password"
                autocomplete="new-password"
                :error="form.errors.password"
                autofocus
            />

            <Field
                v-model="form.password_confirmation"
                name="password_confirmation"
                :label="t('Confirm new password')"
                type="password"
                autocomplete="new-password"
                :error="form.errors.password_confirmation"
            />

            <Button type="submit" full :processing="form.processing">{{
                t("Change password")
            }}</Button>
        </form>

        <template v-if="logoutUrl" #footer>
            <TextLink
                :href="logoutUrl"
                method="post"
                as="button"
                type="button"
                >{{ t("Log out") }}</TextLink
            >
        </template>
    </AuthLayout>
</template>
