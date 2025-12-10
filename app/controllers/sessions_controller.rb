class SessionsController < ApplicationController
  allow_unauthenticated_access only: %i[ new create ]

  def new
  end

  def create
    session[:email_address] = params[:email_address]
    redirect_to new_session_credentials_path
  end

  def destroy
    terminate_session
    redirect_to new_session_path, status: :see_other
  end
end
