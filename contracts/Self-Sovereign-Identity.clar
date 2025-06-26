(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u101))
(define-constant ERR_INVALID_ISSUER (err u102))
(define-constant ERR_CREDENTIAL_EXPIRED (err u103))
(define-constant ERR_ALREADY_EXISTS (err u104))
(define-constant ERR_INVALID_PROOF_REQUEST (err u105))

(define-map credentials
  { holder: principal, credential-id: (string-ascii 64) }
  {
    issuer: principal,
    credential-type: (string-ascii 32),
    data-hash: (buff 32),
    issued-at: uint,
    expires-at: (optional uint),
    revoked: bool,
    metadata: (string-ascii 256)
  }
)

(define-map trusted-issuers
  principal
  {
    name: (string-ascii 64),
    verified: bool,
    added-at: uint
  }
)

(define-map proof-requests
  { requester: principal, request-id: (string-ascii 64) }
  {
    holder: principal,
    credential-types: (list 5 (string-ascii 32)),
    purpose: (string-ascii 128),
    created-at: uint,
    expires-at: uint,
    status: (string-ascii 16)
  }
)

(define-map proof-responses
  { holder: principal, request-id: (string-ascii 64) }
  {
    requester: principal,
    shared-credentials: (list 5 (string-ascii 64)),
    response-hash: (buff 32),
    responded-at: uint,
    approved: bool
  }
)

(define-map user-profiles
  principal
  {
    did: (string-ascii 128),
    public-key: (buff 33),
    created-at: uint,
    last-updated: uint,
    active: bool
  }
)

(define-data-var next-credential-nonce uint u0)
(define-data-var next-request-nonce uint u0)

(define-public (register-user (did (string-ascii 128)) (public-key (buff 33)))
  (let ((user tx-sender))
    (asserts! (is-none (map-get? user-profiles user)) ERR_ALREADY_EXISTS)
    (ok (map-set user-profiles user {
      did: did,
      public-key: public-key,
      created-at: stacks-block-height,
      last-updated: stacks-block-height,
      active: true
    }))
  )
)

(define-public (add-trusted-issuer (issuer principal) (name (string-ascii 64)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (ok (map-set trusted-issuers issuer {
      name: name,
      verified: true,
      added-at: stacks-block-height
    }))
  )
)

(define-public (issue-credential 
  (holder principal)
  (credential-id (string-ascii 64))
  (credential-type (string-ascii 32))
  (data-hash (buff 32))
  (expires-at (optional uint))
  (metadata (string-ascii 256))
)
  (let ((issuer tx-sender))
    (asserts! (is-some (map-get? trusted-issuers issuer)) ERR_INVALID_ISSUER)
    (asserts! (is-none (map-get? credentials { holder: holder, credential-id: credential-id })) ERR_ALREADY_EXISTS)
    (ok (map-set credentials 
      { holder: holder, credential-id: credential-id }
      {
        issuer: issuer,
        credential-type: credential-type,
        data-hash: data-hash,
        issued-at: stacks-block-height,
        expires-at: expires-at,
        revoked: false,
        metadata: metadata
      }
    ))
  )
)

(define-public (revoke-credential (holder principal) (credential-id (string-ascii 64)))
  (let ((credential (unwrap! (map-get? credentials { holder: holder, credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get issuer credential)) ERR_UNAUTHORIZED)
    (ok (map-set credentials 
      { holder: holder, credential-id: credential-id }
      (merge credential { revoked: true })
    ))
  )
)

(define-public (create-proof-request
  (request-id (string-ascii 64))
  (holder principal)
  (credential-types (list 5 (string-ascii 32)))
  (purpose (string-ascii 128))
  (expires-in-blocks uint)
)
  (let ((requester tx-sender))
    (asserts! (is-none (map-get? proof-requests { requester: requester, request-id: request-id })) ERR_ALREADY_EXISTS)
    (ok (map-set proof-requests
      { requester: requester, request-id: request-id }
      {
        holder: holder,
        credential-types: credential-types,
        purpose: purpose,
        created-at: stacks-block-height,
        expires-at: (+ stacks-block-height expires-in-blocks),
        status: "pending"
      }
    ))
  )
)

(define-public (respond-to-proof-request
  (requester principal)
  (request-id (string-ascii 64))
  (shared-credentials (list 5 (string-ascii 64)))
  (response-hash (buff 32))
  (approved bool)
)
  (let (
    (holder tx-sender)
    (request (unwrap! (map-get? proof-requests { requester: requester, request-id: request-id }) ERR_INVALID_PROOF_REQUEST))
  )
    (asserts! (is-eq holder (get holder request)) ERR_UNAUTHORIZED)
    (asserts! (< stacks-block-height (get expires-at request)) ERR_CREDENTIAL_EXPIRED)
    (asserts! (is-eq (get status request) "pending") ERR_INVALID_PROOF_REQUEST)
    (map-set proof-requests
      { requester: requester, request-id: request-id }
      (merge request { status: (if approved "approved" "rejected") })
    )
    (ok (map-set proof-responses
      { holder: holder, request-id: request-id }
      {
        requester: requester,
        shared-credentials: shared-credentials,
        response-hash: response-hash,
        responded-at: stacks-block-height,
        approved: approved
      }
    ))
  )
)

(define-public (update-user-profile (did (string-ascii 128)) (public-key (buff 33)))
  (let (
    (user tx-sender)
    (profile (unwrap! (map-get? user-profiles user) ERR_CREDENTIAL_NOT_FOUND))
  )
    (ok (map-set user-profiles user
      (merge profile {
        did: did,
        public-key: public-key,
        last-updated: stacks-block-height
      })
    ))
  )
)

(define-public (deactivate-user)
  (let (
    (user tx-sender)
    (profile (unwrap! (map-get? user-profiles user) ERR_CREDENTIAL_NOT_FOUND))
  )
    (ok (map-set user-profiles user
      (merge profile { active: false, last-updated: stacks-block-height })
    ))
  )
)

(define-read-only (get-credential (holder principal) (credential-id (string-ascii 64)))
  (map-get? credentials { holder: holder, credential-id: credential-id })
)

(define-read-only (get-user-profile (user principal))
  (map-get? user-profiles user)
)

(define-read-only (get-trusted-issuer (issuer principal))
  (map-get? trusted-issuers issuer)
)

(define-read-only (get-proof-request (requester principal) (request-id (string-ascii 64)))
  (map-get? proof-requests { requester: requester, request-id: request-id })
)

(define-read-only (get-proof-response (holder principal) (request-id (string-ascii 64)))
  (map-get? proof-responses { holder: holder, request-id: request-id })
)

(define-read-only (is-credential-valid (holder principal) (credential-id (string-ascii 64)))
  (match (map-get? credentials { holder: holder, credential-id: credential-id })
    credential (and 
      (not (get revoked credential))
      (match (get expires-at credential)
        expiry (< stacks-block-height expiry)
        true
      )
    )
    false
  )
)

(define-read-only (verify-credential-ownership (holder principal) (credential-id (string-ascii 64)) (expected-hash (buff 32)))
  (match (map-get? credentials { holder: holder, credential-id: credential-id })
    credential (and
      (is-eq (get data-hash credential) expected-hash)
      (is-credential-valid holder credential-id)
    )
    false
  )
)

(define-read-only (get-contract-info)
  {
    owner: CONTRACT_OWNER,
    current-block: stacks-block-height,
    next-credential-nonce: (var-get next-credential-nonce),
    next-request-nonce: (var-get next-request-nonce)
  }
)
