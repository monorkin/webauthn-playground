Rails.application.routes.draw do
  get "up" => "rails/health#show", as: :rails_health_check

  resource :session do
    resource :credentials, only: %i[ new create ], controller: "sessions/credentials"
  end
  resources :passwords, param: :token

  namespace :webauthn do
    resources :credentials, only: :destroy
    resource :registration, only: [ :new, :create ]
  end

  root "home#index"
end
