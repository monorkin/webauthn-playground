class Webauthn::RelyingParty
  attr_reader :id, :name

  def initialize(id: Webauthn::Current.host, name: Rails.application.name)
    @id = id
    @name = name
  end

  def as_json(*)
    { id: id, name: name }
  end
end
