<div class="space-y-6">
    <x-guardian::slot place="change-password.top" />

    <tk:form.section
        title:level="1"
        :toast="false"
        :title="__('Change your password')"
        :subtitle="match ($reason) {
            'compromised' => __('Your password appeared in a data breach of another website. Choose a new one to continue.'),
            'expired' => __('Your password expired. Choose a new one to continue.'),
            default => __('You need to choose a new password before continuing.'),
        }"
    >
        <x-guardian::slot place="change-password.before" />

        <tk:password
            :label="__('New password')"
            placeholder
            name="password"
            required
            autocomplete="new-password"
            autofocus
        />

        <tk:password
            :label="__('Confirm new password')"
            placeholder
            name="password_confirmation"
            required
            autocomplete="new-password"
        />

        <tk:submit :label="__('Change password')" class="w-full" variant="accent" />
    </tk:form.section>

    <x-guardian::slot place="change-password.after" />

    @if ($logoutUrl = guardian()->getLogoutUrl())
        <tk:separator />

        <div class="flex justify-center">
            <tk:link :label="__('Log out')" :href="$logoutUrl" />
        </div>
    @endif
</div>
