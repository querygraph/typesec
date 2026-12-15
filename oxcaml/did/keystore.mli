(** The [DidKeyStore] boundary: signing, verification and payload AEAD. *)

type t = {
  sign : Did.t -> string -> (string, Did_error.t) result;
      (** [sign signer message]: hex signature *)
  verify : Document.verification_method -> string -> string -> (unit, Did_error.t) result;
      (** [verify method message signature_hex] *)
  encrypt_for :
    sender:Did.t -> recipient_public:string -> plaintext:string -> nonce:string -> aad:string ->
    (string, Did_error.t) result;
      (** hex ciphertext; [aad] is authenticated, not encrypted *)
  decrypt_for :
    recipient:Did.t -> sender_public:string -> nonce:string -> ciphertext_hex:string -> aad:string ->
    (string, Did_error.t) result;
      (** [aad] must equal the bytes given to [encrypt_for] *)
}
