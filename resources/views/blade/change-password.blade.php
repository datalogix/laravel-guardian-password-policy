<x-guardian::card
    page="change-password"
    :title="__('Change your password')"
    :description="match ($reason) {
        'compromised' => __('Your password appeared in a data breach of another website. Choose a new one to continue.'),
        'expired' => __('Your password expired. Choose a new one to continue.'),
        default => __('You need to choose a new password before continuing.'),
    }"
>
    <x-guardian::form wire:submit="submit">
        <x-guardian::field
            :label="__('New password')"
            name="password"
            type="password"
            autocomplete="new-password"
            autofocus
        />

        <x-guardian::field
            :label="__('Confirm new password')"
            name="password_confirmation"
            type="password"
            autocomplete="new-password"
        />

        <x-guardian::button type="submit" full>{{ __('Change password') }}</x-guardian::button>
    </x-guardian::form>

    @if ($logoutUrl = guardian()->getLogoutUrl())
        <x-slot:footer>
            <x-guardian::link :href="$logoutUrl">{{ __('Log out') }}</x-guardian::link>
        </x-slot:footer>
    @endif
</x-guardian::card>
