(define-constant ERR_ENDORSEMENT_EXISTS (err u200))
(define-constant ERR_ENDORSEMENT_NOT_FOUND (err u201))
(define-constant ERR_CANNOT_ENDORSE_OWN (err u202))
(define-constant ERR_INVALID_CREDENTIAL (err u203))

(define-map endorsements
  { endorser: principal, holder: principal, credential-id: (string-ascii 64) }
  {
    endorsed-at: uint,
    weight: uint,
    comment: (string-ascii 128),
    active: bool
  }
)

(define-map endorsement-stats
  { holder: principal, credential-id: (string-ascii 64) }
  {
    total-endorsements: uint,
    active-endorsements: uint,
    total-weight: uint,
    last-endorsed: uint,
    endorsement-score: uint
  }
)

(define-map endorser-reputation
  principal
  {
    total-endorsements-given: uint,
    active-endorsements-given: uint,
    endorsements-revoked: uint,
    credibility-score: uint,
    last-activity: uint
  }
)

(define-public (endorse-credential
  (holder principal)
  (credential-id (string-ascii 64))
  (weight uint)
  (comment (string-ascii 128))
)
  (let (
    (endorser tx-sender)
    (endorsement-key { endorser: endorser, holder: holder, credential-id: credential-id })
  )
    (asserts! (not (is-eq endorser holder)) ERR_CANNOT_ENDORSE_OWN)
    (asserts! (and (>= weight u1) (<= weight u100)) ERR_INVALID_CREDENTIAL)
    (asserts! (is-none (map-get? endorsements endorsement-key)) ERR_ENDORSEMENT_EXISTS)
    (let (
      (current-stats (default-to 
        { total-endorsements: u0, active-endorsements: u0, total-weight: u0, last-endorsed: u0, endorsement-score: u0 }
        (map-get? endorsement-stats { holder: holder, credential-id: credential-id })))
      (endorser-rep (default-to 
        { total-endorsements-given: u0, active-endorsements-given: u0, endorsements-revoked: u0, credibility-score: u0, last-activity: u0 }
        (map-get? endorser-reputation endorser)))
      (calculated-score (+ (get endorsement-score current-stats) (* weight u10)))
    )
      (map-set endorsement-stats { holder: holder, credential-id: credential-id }
        (merge current-stats {
          total-endorsements: (+ (get total-endorsements current-stats) u1),
          active-endorsements: (+ (get active-endorsements current-stats) u1),
          total-weight: (+ (get total-weight current-stats) weight),
          last-endorsed: stacks-block-height,
          endorsement-score: calculated-score
        })
      )
      (map-set endorser-reputation endorser
        (merge endorser-rep {
          total-endorsements-given: (+ (get total-endorsements-given endorser-rep) u1),
          active-endorsements-given: (+ (get active-endorsements-given endorser-rep) u1),
          credibility-score: (+ (get credibility-score endorser-rep) u5),
          last-activity: stacks-block-height
        })
      )
      (ok (map-set endorsements endorsement-key {
        endorsed-at: stacks-block-height,
        weight: weight,
        comment: comment,
        active: true
      }))
    )
  )
)

(define-public (revoke-endorsement (holder principal) (credential-id (string-ascii 64)))
  (let (
    (endorser tx-sender)
    (endorsement-key { endorser: endorser, holder: holder, credential-id: credential-id })
    (endorsement (unwrap! (map-get? endorsements endorsement-key) ERR_ENDORSEMENT_NOT_FOUND))
  )
    (asserts! (get active endorsement) ERR_ENDORSEMENT_NOT_FOUND)
    (let (
      (current-stats (unwrap! (map-get? endorsement-stats { holder: holder, credential-id: credential-id }) ERR_INVALID_CREDENTIAL))
      (endorser-rep (unwrap! (map-get? endorser-reputation endorser) ERR_ENDORSEMENT_NOT_FOUND))
      (weight (get weight endorsement))
      (calculated-score (if (>= (get endorsement-score current-stats) (* weight u10))
        (- (get endorsement-score current-stats) (* weight u10)) u0))
    )
      (map-set endorsement-stats { holder: holder, credential-id: credential-id }
        (merge current-stats {
          active-endorsements: (if (> (get active-endorsements current-stats) u0)
            (- (get active-endorsements current-stats) u1) u0),
          total-weight: (if (>= (get total-weight current-stats) weight)
            (- (get total-weight current-stats) weight) u0),
          endorsement-score: calculated-score
        })
      )
      (map-set endorser-reputation endorser
        (merge endorser-rep {
          active-endorsements-given: (if (> (get active-endorsements-given endorser-rep) u0)
            (- (get active-endorsements-given endorser-rep) u1) u0),
          endorsements-revoked: (+ (get endorsements-revoked endorser-rep) u1),
          last-activity: stacks-block-height
        })
      )
      (ok (map-set endorsements endorsement-key (merge endorsement { active: false })))
    )
  )
)

(define-read-only (get-endorsement (endorser principal) (holder principal) (credential-id (string-ascii 64)))
  (map-get? endorsements { endorser: endorser, holder: holder, credential-id: credential-id })
)

(define-read-only (get-endorsement-stats (holder principal) (credential-id (string-ascii 64)))
  (map-get? endorsement-stats { holder: holder, credential-id: credential-id })
)

(define-read-only (get-endorser-reputation (endorser principal))
  (map-get? endorser-reputation endorser)
)

(define-read-only (calculate-endorsement-score (holder principal) (credential-id (string-ascii 64)))
  (match (map-get? endorsement-stats { holder: holder, credential-id: credential-id })
    stats (let (
      (base-score (get endorsement-score stats))
      (endorsement-count (get active-endorsements stats))
      (avg-weight (if (> endorsement-count u0) (/ (get total-weight stats) endorsement-count) u0))
      (diversity-bonus (* endorsement-count u2))
    )
      (+ base-score diversity-bonus avg-weight)
    )
    u0
  )
)
