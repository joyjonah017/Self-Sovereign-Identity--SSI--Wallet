(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u101))
(define-constant ERR_INVALID_ISSUER (err u102))
(define-constant ERR_CREDENTIAL_EXPIRED (err u103))
(define-constant ERR_ALREADY_EXISTS (err u104))
(define-constant ERR_INVALID_PROOF_REQUEST (err u105))

(define-constant ERR_DELEGATION_NOT_FOUND (err u106))
(define-constant ERR_DELEGATION_EXPIRED (err u107))
(define-constant ERR_INVALID_PERMISSIONS (err u108))

(define-constant ERR_TEMPLATE_NOT_FOUND (err u109))
(define-constant ERR_TEMPLATE_VALIDATION_FAILED (err u110))
(define-constant ERR_TEMPLATE_ALREADY_EXISTS (err u111))

(define-constant ERR_TRANSFER_NOT_FOUND (err u112))
(define-constant ERR_TRANSFER_ALREADY_PENDING (err u113))
(define-constant ERR_INVALID_RECIPIENT (err u114))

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

(define-map credential-analytics
  (string-ascii 32)
  {
    total-issued: uint,
    total-used: uint,
    total-active: uint,
    last-used: uint,
    popularity-score: uint
  }
)

(define-map issuer-reputation
  principal
  {
    credentials-issued: uint,
    credentials-used: uint,
    credentials-revoked: uint,
    reputation-score: uint,
    last-activity: uint
  }
)

(define-map holder-reputation
  principal
  {
    credentials-held: uint,
    proofs-shared: uint,
    proofs-approved: uint,
    activity-score: uint,
    last-activity: uint
  }
)

(define-public (track-credential-usage (credential-type (string-ascii 32)) (holder principal))
  (let (
    (current-analytics (default-to { total-issued: u0, total-used: u0, total-active: u0, last-used: u0, popularity-score: u0 }
      (map-get? credential-analytics credential-type)))
    (current-holder-rep (default-to { credentials-held: u0, proofs-shared: u0, proofs-approved: u0, activity-score: u0, last-activity: u0 }
      (map-get? holder-reputation holder)))
  )
    (map-set credential-analytics credential-type
      (merge current-analytics {
        total-used: (+ (get total-used current-analytics) u1),
        last-used: stacks-block-height,
        popularity-score: (+ (get popularity-score current-analytics) u10)
      })
    )
    (ok (map-set holder-reputation holder
      (merge current-holder-rep {
        proofs-shared: (+ (get proofs-shared current-holder-rep) u1),
        activity-score: (+ (get activity-score current-holder-rep) u5),
        last-activity: stacks-block-height
      })
    ))
  )
)

(define-public (update-issuer-reputation (issuer principal) (action (string-ascii 10)))
  (let (
    (current-rep (default-to { credentials-issued: u0, credentials-used: u0, credentials-revoked: u0, reputation-score: u0, last-activity: u0 }
      (map-get? issuer-reputation issuer)))
    (score-change (if (is-eq action "issued") u15 (if (is-eq action "used") u10 (to-uint (- 5)))))
  )
    (ok (map-set issuer-reputation issuer
      (merge current-rep {
        credentials-issued: (if (is-eq action "issued") (+ (get credentials-issued current-rep) u1) (get credentials-issued current-rep)),
        credentials-used: (if (is-eq action "used") (+ (get credentials-used current-rep) u1) (get credentials-used current-rep)),
        credentials-revoked: (if (is-eq action "revoked") (+ (get credentials-revoked current-rep) u1) (get credentials-revoked current-rep)),
        reputation-score: (+ (get reputation-score current-rep) score-change),
        last-activity: stacks-block-height
      })
    ))
  )
)

(define-read-only (get-credential-analytics (credential-type (string-ascii 32)))
  (map-get? credential-analytics credential-type)
)

(define-read-only (get-issuer-reputation (issuer principal))
  (map-get? issuer-reputation issuer)
)

(define-read-only (get-holder-reputation (holder principal))
  (map-get? holder-reputation holder)
)

(define-read-only (get-top-credential-types)
  (ok "analytics-available")
)

(define-read-only (calculate-trust-score (issuer principal))
  (match (map-get? issuer-reputation issuer)
    rep (let (
      (base-score (get reputation-score rep))
      (usage-ratio (if (> (get credentials-issued rep) u0) 
        (/ (* (get credentials-used rep) u100) (get credentials-issued rep)) u0))
      (revocation-penalty (* (get credentials-revoked rep) u10))
    )
      (if (> base-score revocation-penalty) (+ base-score usage-ratio (- revocation-penalty)) u0)
    )
    u0
  )
)



(define-map credential-delegations
  { owner: principal, delegate: principal, credential-id: (string-ascii 64) }
  {
    permissions: (list 3 (string-ascii 16)),
    granted-at: uint,
    expires-at: uint,
    active: bool,
    purpose: (string-ascii 128)
  }
)

(define-map delegation-permissions
  principal
  {
    total-delegations: uint,
    active-delegations: uint,
    last-delegation: uint
  }
)

(define-public (grant-credential-permission
  (delegate principal)
  (credential-id (string-ascii 64))
  (permissions (list 3 (string-ascii 16)))
  (expires-in-blocks uint)
  (purpose (string-ascii 128))
)
  (let (
    (owner tx-sender)
    (credential (unwrap! (map-get? credentials { holder: owner, credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
    (delegation-key { owner: owner, delegate: delegate, credential-id: credential-id })
  )
    (asserts! (> (len permissions) u0) ERR_INVALID_PERMISSIONS)
    (asserts! (> expires-in-blocks u0) ERR_INVALID_PERMISSIONS)
    (asserts! (is-none (map-get? credential-delegations delegation-key)) ERR_ALREADY_EXISTS)
    (let (
      (current-perms (default-to { total-delegations: u0, active-delegations: u0, last-delegation: u0 }
        (map-get? delegation-permissions delegate)))
    )
      (map-set delegation-permissions delegate
        (merge current-perms {
          total-delegations: (+ (get total-delegations current-perms) u1),
          active-delegations: (+ (get active-delegations current-perms) u1),
          last-delegation: stacks-block-height
        })
      )
      (ok (map-set credential-delegations delegation-key {
        permissions: permissions,
        granted-at: stacks-block-height,
        expires-at: (+ stacks-block-height expires-in-blocks),
        active: true,
        purpose: purpose
      }))
    )
  )
)

(define-public (revoke-credential-permission
  (delegate principal)
  (credential-id (string-ascii 64))
)
  (let (
    (owner tx-sender)
    (delegation-key { owner: owner, delegate: delegate, credential-id: credential-id })
    (delegation (unwrap! (map-get? credential-delegations delegation-key) ERR_DELEGATION_NOT_FOUND))
  )
    (asserts! (get active delegation) ERR_DELEGATION_NOT_FOUND)
    (let (
      (current-perms (default-to { total-delegations: u0, active-delegations: u0, last-delegation: u0 }
        (map-get? delegation-permissions delegate)))
    )
      (map-set delegation-permissions delegate
        (merge current-perms {
          active-delegations: (if (> (get active-delegations current-perms) u0)
            (- (get active-delegations current-perms) u1) u0)
        })
      )
      (ok (map-set credential-delegations delegation-key
        (merge delegation { active: false })
      ))
    )
  )
)

(define-read-only (get-credential-delegation
  (owner principal)
  (delegate principal)
  (credential-id (string-ascii 64))
)
  (map-get? credential-delegations { owner: owner, delegate: delegate, credential-id: credential-id })
)

(define-read-only (check-delegation-permission
  (owner principal)
  (delegate principal)
  (credential-id (string-ascii 64))
  (required-permission (string-ascii 16))
)
  (match (map-get? credential-delegations { owner: owner, delegate: delegate, credential-id: credential-id })
    delegation (and
      (get active delegation)
      (< stacks-block-height (get expires-at delegation))
      (is-some (index-of? (get permissions delegation) required-permission))
    )
    false
  )
)

(define-read-only (get-delegate-stats (delegate principal))
  (map-get? delegation-permissions delegate)
)


(define-map credential-templates
  { template-id: (string-ascii 32), issuer: principal }
  {
    name: (string-ascii 64),
    schema-fields: (list 10 (string-ascii 32)),
    required-fields: (list 10 (string-ascii 32)),
    default-expiry-blocks: (optional uint),
    validation-rules: (string-ascii 256),
    template-version: uint,
    created-at: uint,
    active: bool
  }
)

(define-map template-usage-stats
  (string-ascii 32)
  {
    total-credentials: uint,
    active-credentials: uint,
    last-used: uint,
    issuer-count: uint
  }
)

(define-data-var template-nonce uint u0)

(define-public (create-credential-template
  (template-id (string-ascii 32))
  (name (string-ascii 64))
  (schema-fields (list 10 (string-ascii 32)))
  (required-fields (list 10 (string-ascii 32)))
  (default-expiry-blocks (optional uint))
  (validation-rules (string-ascii 256))
)
  (let ((issuer tx-sender))
    (asserts! (is-some (map-get? trusted-issuers issuer)) ERR_INVALID_ISSUER)
    (asserts! (is-none (map-get? credential-templates { template-id: template-id, issuer: issuer })) ERR_TEMPLATE_ALREADY_EXISTS)
    (asserts! (> (len schema-fields) u0) ERR_TEMPLATE_VALIDATION_FAILED)
    (let (
      (current-stats (default-to { total-credentials: u0, active-credentials: u0, last-used: u0, issuer-count: u0 }
        (map-get? template-usage-stats template-id)))
    )
      (map-set template-usage-stats template-id
        (merge current-stats { issuer-count: (+ (get issuer-count current-stats) u1) })
      )
      (var-set template-nonce (+ (var-get template-nonce) u1))
      (ok (map-set credential-templates
        { template-id: template-id, issuer: issuer }
        {
          name: name,
          schema-fields: schema-fields,
          required-fields: required-fields,
          default-expiry-blocks: default-expiry-blocks,
          validation-rules: validation-rules,
          template-version: u1,
          created-at: stacks-block-height,
          active: true
        }
      ))
    )
  )
)

(define-public (issue-credential-from-template
  (template-id (string-ascii 32))
  (holder principal)
  (credential-id (string-ascii 64))
  (data-hash (buff 32))
  (custom-expiry (optional uint))
  (metadata (string-ascii 256))
)
  (let (
    (issuer tx-sender)
    (template (unwrap! (map-get? credential-templates { template-id: template-id, issuer: issuer }) ERR_TEMPLATE_NOT_FOUND))
  )
    (asserts! (get active template) ERR_TEMPLATE_NOT_FOUND)
    (asserts! (is-none (map-get? credentials { holder: holder, credential-id: credential-id })) ERR_ALREADY_EXISTS)
    (let (
      (expiry-blocks (match custom-expiry
        custom-exp (some (+ stacks-block-height custom-exp))
        (match (get default-expiry-blocks template)
          default-exp (some (+ stacks-block-height default-exp))
          none
        )
      ))
      (current-stats (default-to { total-credentials: u0, active-credentials: u0, last-used: u0, issuer-count: u0 }
        (map-get? template-usage-stats template-id)))
    )
      (map-set template-usage-stats template-id
        (merge current-stats {
          total-credentials: (+ (get total-credentials current-stats) u1),
          active-credentials: (+ (get active-credentials current-stats) u1),
          last-used: stacks-block-height
        })
      )
      (map-set credentials
        { holder: holder, credential-id: credential-id }
        {
          issuer: issuer,
          credential-type: template-id,
          data-hash: data-hash,
          issued-at: stacks-block-height,
          expires-at: expiry-blocks,
          revoked: false,
          metadata: metadata
        }
      )
      (ok template-id)
    )
  )
)

(define-read-only (get-credential-template (template-id (string-ascii 32)) (issuer principal))
  (map-get? credential-templates { template-id: template-id, issuer: issuer })
)

(define-read-only (get-template-usage-stats (template-id (string-ascii 32)))
  (map-get? template-usage-stats template-id)
)

(define-read-only (validate-template-compliance (template-id (string-ascii 32)) (issuer principal) (field-count uint))
  (match (map-get? credential-templates { template-id: template-id, issuer: issuer })
    template (and
      (get active template)
      (>= field-count (len (get required-fields template)))
    )
    false
  )
)

(define-map pending-transfers
  { holder: principal, credential-id: (string-ascii 64) }
  {
    recipient: principal,
    initiated-at: uint,
    expires-at: uint,
    reason: (string-ascii 128)
  }
)

(define-map transfer-history
  { credential-id: (string-ascii 64), transfer-id: uint }
  {
    from: principal,
    to: principal,
    transferred-at: uint,
    reason: (string-ascii 128)
  }
)

(define-data-var transfer-counter uint u0)

(define-public (initiate-transfer 
  (credential-id (string-ascii 64))
  (recipient principal)
  (expires-in-blocks uint)
  (reason (string-ascii 128))
)
  (let (
    (holder tx-sender)
    (credential (unwrap! (map-get? credentials { holder: holder, credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
  )
    (asserts! (not (is-eq holder recipient)) ERR_INVALID_RECIPIENT)
    (asserts! (not (get revoked credential)) ERR_CREDENTIAL_NOT_FOUND)
    (asserts! (is-none (map-get? pending-transfers { holder: holder, credential-id: credential-id })) ERR_TRANSFER_ALREADY_PENDING)
    (ok (map-set pending-transfers
      { holder: holder, credential-id: credential-id }
      {
        recipient: recipient,
        initiated-at: stacks-block-height,
        expires-at: (+ stacks-block-height expires-in-blocks),
        reason: reason
      }
    ))
  )
)

(define-public (accept-transfer (from principal) (credential-id (string-ascii 64)))
  (let (
    (recipient tx-sender)
    (transfer (unwrap! (map-get? pending-transfers { holder: from, credential-id: credential-id }) ERR_TRANSFER_NOT_FOUND))
    (credential (unwrap! (map-get? credentials { holder: from, credential-id: credential-id }) ERR_CREDENTIAL_NOT_FOUND))
  )
    (asserts! (is-eq recipient (get recipient transfer)) ERR_UNAUTHORIZED)
    (asserts! (< stacks-block-height (get expires-at transfer)) ERR_CREDENTIAL_EXPIRED)
    (map-delete credentials { holder: from, credential-id: credential-id })
    (map-set credentials { holder: recipient, credential-id: credential-id } credential)
    (map-set transfer-history
      { credential-id: credential-id, transfer-id: (var-get transfer-counter) }
      {
        from: from,
        to: recipient,
        transferred-at: stacks-block-height,
        reason: (get reason transfer)
      }
    )
    (var-set transfer-counter (+ (var-get transfer-counter) u1))
    (map-delete pending-transfers { holder: from, credential-id: credential-id })
    (ok true)
  )
)

(define-public (cancel-transfer (credential-id (string-ascii 64)))
  (let ((holder tx-sender))
    (asserts! (is-some (map-get? pending-transfers { holder: holder, credential-id: credential-id })) ERR_TRANSFER_NOT_FOUND)
    (ok (map-delete pending-transfers { holder: holder, credential-id: credential-id }))
  )
)

(define-read-only (get-pending-transfer (holder principal) (credential-id (string-ascii 64)))
  (map-get? pending-transfers { holder: holder, credential-id: credential-id })
)

(define-read-only (get-transfer-history (credential-id (string-ascii 64)) (transfer-id uint))
  (map-get? transfer-history { credential-id: credential-id, transfer-id: transfer-id })
)