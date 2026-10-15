<tk:page.auth.change-password
    :$reason
    :logout-url="guardian()->logoutUrl() ?: false"
    new-password-confirmation:label="Confirm new password"
/>
