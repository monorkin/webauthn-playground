class User < ApplicationRecord
  has_secure_password
  has_many :sessions, dependent: :destroy
  has_many :webauthn_credentials, class_name: "Webauthn::Credential", dependent: :destroy

  normalizes :email_address, with: ->(e) { e.strip.downcase }
end
