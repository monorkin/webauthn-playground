class Sessions::CredentialsController < ApplicationController
  allow_unauthenticated_access
  rate_limit to: 10, within: 3.minutes, only: :create, with: -> { redirect_to new_session_path, alert: "Try again later." }

  def new
    @user = User.find_by(email_address: session[:email_address])

    if @user&.webauthn_credentials&.any?
      @webauthn_options = Webauthn::CredentialRequestOptions.new(credentials: @user.webauthn_credentials)
      session[:webauthn_challenge] = @webauthn_options.challenge
    end
  end

  def create
    if params[:credential_id].present?
      authenticate_with_webauthn
    else
      authenticate_with_password
    end
  end

  private
    def authenticate_with_password
      if user = User.authenticate_by(password: params[:password], email_address: session.delete(:email_address))
        start_new_session_for user
        redirect_to after_authentication_url
      else
        redirect_to new_session_path, alert: "Try another email address or password."
      end
    end

    def authenticate_with_webauthn
      user = User.find_by(email_address: session[:email_address])
      credential = user&.webauthn_credentials&.find_by(credential_id: params[:credential_id])

      authentication = Webauthn::CredentialAuthentication.new(
        credential: credential,
        authenticator_data: params[:authenticator_data],
        client_data_json: params[:client_data_json],
        signature: params[:signature],
        expected_challenge: session.delete(:webauthn_challenge),
        expected_origin: "#{request.scheme}://#{request.host_with_port}"
      )

      if authentication.valid?
        session.delete(:email_address)
        start_new_session_for user
        redirect_to after_authentication_url
      else
        redirect_to new_session_path, alert: "Passkey authentication failed."
      end
    end
end
