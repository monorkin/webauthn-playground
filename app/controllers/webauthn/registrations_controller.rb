class Webauthn::RegistrationsController < ApplicationController
  def new
    @options = Webauthn::CredentialCreationOptions.new(
      id: Current.user.id,
      name: Current.user.email_address,
      display_name: Current.user.email_address
    )

    session[:webauthn_challenge] = @options.challenge
  end

  def create
    registration = Webauthn::CredentialRegistration.new(
      client_data_json: params[:client_data_json],
      attestation_object: params[:attestation_object],
      expected_challenge: session.delete(:webauthn_challenge),
      expected_origin: "#{request.scheme}://#{request.host_with_port}"
    )

    if registration.valid?
      Current.user.webauthn_credentials.create!(
        credential_id: registration.credential_id,
        public_key: registration.public_key_bytes,
        sign_count: registration.sign_count
      )
      redirect_to root_path, notice: "Passkey registered successfully"
    else
      redirect_to root_path, alert: registration.errors.full_messages.to_sentence
    end
  end
end
