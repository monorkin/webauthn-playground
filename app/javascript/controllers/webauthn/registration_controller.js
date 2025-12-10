import { Controller } from "@hotwired/stimulus"

export default class extends Controller {
  static values = { options: Object }
  static targets = ["credentialId", "clientDataJson", "attestationObject"]

  async register() {
    const options = this.optionsValue

    // Convert base64url strings to ArrayBuffers for the WebAuthn API
    const publicKeyOptions = {
      ...options,
      challenge: this.base64urlToBuffer(options.challenge),
      user: {
        ...options.user,
        id: this.base64urlToBuffer(options.user.id)
      }
    }

    try {
      const credential = await navigator.credentials.create({ publicKey: publicKeyOptions })

      // Fill in the hidden fields with base64url-encoded values
      this.credentialIdTarget.value = this.bufferToBase64url(credential.rawId)
      this.clientDataJsonTarget.value = this.bufferToBase64url(credential.response.clientDataJSON)
      this.attestationObjectTarget.value = this.bufferToBase64url(credential.response.attestationObject)

      // Submit the form
      this.element.requestSubmit()
    } catch (error) {
      console.error("WebAuthn registration failed:", error)
    }
  }

  base64urlToBuffer(base64url) {
    const padding = "=".repeat((4 - (base64url.length % 4)) % 4)
    const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/") + padding
    const binary = atob(base64)
    const buffer = new ArrayBuffer(binary.length)
    const bytes = new Uint8Array(buffer)
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i)
    }
    return buffer
  }

  bufferToBase64url(buffer) {
    const bytes = new Uint8Array(buffer)
    let binary = ""
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i])
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "")
  }
}
