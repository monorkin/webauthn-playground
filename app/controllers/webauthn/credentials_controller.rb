class Webauthn::CredentialsController < ApplicationController
  before_action :set_credential, only: :destroy

  def destroy
    @credential.destroy
    redirect_to home_index_path, notice: "Credential removed"
  end

  private
    def set_credential
      @credential = Current.user.webauthn_credentials.find(params[:id])
    end
end
