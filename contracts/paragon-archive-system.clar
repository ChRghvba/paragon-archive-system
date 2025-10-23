;; paragon-archive-system

(define-constant protocol-admin tx-sender)
(define-data-var asset-count uint u0)
(define-data-var ownership-transfer-count uint u0)
(define-data-var audit-log-count uint u0)
(define-data-var multisig-counter uint u0)
(define-constant ERR_ADMIN_REQUIRED (err u400))
(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_SIZE_VIOLATION (err u403))
(define-constant ERR_VALUE_BOUNDS (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_INVALID_PRINCIPAL (err u406))
(define-constant ERR_TAG_INVALID (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))


(define-map lockdown-records
  { asset-key: uint }
  {
    lockdown-cause: (string-ascii 128),
    locked-by: principal,
    locked-at: uint,
    threat-rating: uint,
    needs-review: bool,
    unlock-height: uint
  }
)

(define-map signature-proposals
  { proposal-key: uint }
  {
    target-asset: uint,
    action-name: (string-ascii 32),
    proposer: principal,
    sigs-needed: uint,
    sigs-obtained: uint,
    approvers-list: (list 5 principal),
    proposed-at: uint,
    completed: bool
  }
)

(define-map vault-assets
  { asset-key: uint }
  {
    resource-name: (string-ascii 64),
    controller: principal,
    weight-value: uint,
    creation-height: uint,
    metadata-info: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

(define-map viewer-grants
  { asset-key: uint, watcher: principal }
  { can-view: bool }
)

(define-map transfer-log
  { asset-key: uint, log-index: uint }
  {
    prior-controller: principal,
    next-controller: principal,
    transfer-height: uint,
    verified: bool
  }
)

(define-map audit-entries
  { asset-key: uint, log-index: uint }
  {
    event-type: (string-ascii 32),
    event-actor: principal,
    event-height: uint,
    prior-weight: uint,
    hash-proof: (buff 32)
  }
)

(define-private (validate-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tags (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag tags)) (len tags))
  )
)

(define-private (check-asset-presence (asset-key uint))
  (is-some (map-get? vault-assets { asset-key: asset-key }))
)

(define-private (verify-controller (asset-key uint) (controller principal))
  (match (map-get? vault-assets { asset-key: asset-key })
    asset-info (is-eq (get controller asset-info) controller)
    false
  )
)

(define-private (fetch-weight (asset-key uint))
  (default-to u0
    (get weight-value
      (map-get? vault-assets { asset-key: asset-key })
    )
  )
)


(define-public (register-new-asset 
  (resource-name (string-ascii 64))
  (weight-value uint)
  (metadata-info (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (asset-key (+ (var-get asset-count) u1))
    )
    (asserts! (> (len resource-name) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len resource-name) u65) ERR_SIZE_VIOLATION)
    (asserts! (> weight-value u0) ERR_VALUE_BOUNDS)
    (asserts! (< weight-value u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len metadata-info) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len metadata-info) u129) ERR_SIZE_VIOLATION)
    (asserts! (validate-tags tag-list) ERR_TAG_INVALID)

    (map-insert vault-assets
      { asset-key: asset-key }
      {
        resource-name: resource-name,
        controller: tx-sender,
        weight-value: weight-value,
        creation-height: block-height,
        metadata-info: metadata-info,
        tag-list: tag-list
      }
    )

    (map-insert viewer-grants
      { asset-key: asset-key, watcher: tx-sender }
      { can-view: true }
    )

    (var-set asset-count asset-key)
    (ok asset-key)
  )
)

(define-public (reassign-controller (asset-key uint) (next-controller principal))
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller asset-info) tx-sender) ERR_UNAUTHORIZED)

    (map-set vault-assets
      { asset-key: asset-key }
      (merge asset-info { controller: next-controller })
    )
    (ok true)
  )
)

(define-public (transfer-with-verification 
  (asset-key uint) 
  (next-controller principal)
  (signature-proof (buff 65))
)
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
      (log-index (+ (var-get ownership-transfer-count) u1))
      (prior-controller (get controller asset-info))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (is-eq prior-controller tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq prior-controller next-controller)) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len signature-proof) u0) ERR_SIZE_VIOLATION)

    (map-insert transfer-log
      { asset-key: asset-key, log-index: log-index }
      {
        prior-controller: prior-controller,
        next-controller: next-controller,
        transfer-height: block-height,
        verified: true
      }
    )

    (map-set vault-assets
      { asset-key: asset-key }
      (merge asset-info { controller: next-controller })
    )

    (map-set viewer-grants
      { asset-key: asset-key, watcher: next-controller }
      { can-view: true }
    )

    (var-set ownership-transfer-count log-index)
    (ok log-index)
  )
)

(define-public (log-security-event 
  (asset-key uint) 
  (event-type (string-ascii 32)) 
  (hash-proof (buff 32))
)
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
      (log-index (+ (var-get audit-log-count) u1))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (or 
      (is-eq (get controller asset-info) tx-sender)
      (is-eq tx-sender protocol-admin)
    ) ERR_UNAUTHORIZED)
    (asserts! (> (len event-type) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len event-type) u33) ERR_SIZE_VIOLATION)

    (var-set audit-log-count log-index)
    (ok log-index)
  )
)

(define-public (halt-asset (asset-key uint) (halt-reason (string-ascii 64)))
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (or 
      (is-eq (get controller asset-info) tx-sender)
      (is-eq tx-sender protocol-admin)
    ) ERR_UNAUTHORIZED)
    (asserts! (> (len halt-reason) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len halt-reason) u65) ERR_SIZE_VIOLATION)

    (map-set vault-assets
      { asset-key: asset-key }
      (merge asset-info { 
        weight-value: u0,
        metadata-info: (concat "FROZEN: " halt-reason)
      })
    )
    (ok true)
  )
)


(define-public (update-asset-data 
  (asset-key uint)
  (new-resource-name (string-ascii 64))
  (new-weight-value uint)
  (new-metadata-info (string-ascii 128))
  (new-tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller asset-info) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-resource-name) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len new-resource-name) u65) ERR_SIZE_VIOLATION)
    (asserts! (> new-weight-value u0) ERR_VALUE_BOUNDS)
    (asserts! (< new-weight-value u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len new-metadata-info) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len new-metadata-info) u129) ERR_SIZE_VIOLATION)
    (asserts! (validate-tags new-tag-list) ERR_TAG_INVALID)

    (map-set vault-assets
      { asset-key: asset-key }
      (merge asset-info { 
        resource-name: new-resource-name, 
        weight-value: new-weight-value, 
        metadata-info: new-metadata-info, 
        tag-list: new-tag-list 
      })
    )
    (ok true)
  )
)

(define-public (initiate-lockdown 
  (asset-key uint) 
  (lockdown-cause (string-ascii 128))
  (threat-rating uint)
  (lockdown-duration uint)
)
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
      (unlock-height (+ block-height lockdown-duration))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (or 
      (is-eq (get controller asset-info) tx-sender)
      (is-eq tx-sender protocol-admin)
    ) ERR_UNAUTHORIZED)
    (asserts! (> (len lockdown-cause) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len lockdown-cause) u129) ERR_SIZE_VIOLATION)
    (asserts! (> threat-rating u0) ERR_VALUE_BOUNDS)
    (asserts! (<= threat-rating u5) ERR_VALUE_BOUNDS)
    (asserts! (> lockdown-duration u0) ERR_VALUE_BOUNDS)
    (asserts! (<= lockdown-duration u525600) ERR_VALUE_BOUNDS)

    (asserts! (is-none (map-get? lockdown-records { asset-key: asset-key })) ERR_ALREADY_EXISTS)

    (map-insert lockdown-records
      { asset-key: asset-key }
      {
        lockdown-cause: lockdown-cause,
        locked-by: tx-sender,
        locked-at: block-height,
        threat-rating: threat-rating,
        needs-review: (>= threat-rating u3),
        unlock-height: unlock-height
      }
    )
    (ok true)
  )
)

(define-public (create-multisig-proposal 
  (asset-key uint) 
  (action-name (string-ascii 32))
  (approvers-list (list 5 principal))
  (sigs-needed uint)
)
  (let
    (
      (asset-info (unwrap! (map-get? vault-assets { asset-key: asset-key }) ERR_NOT_FOUND))
      (proposal-key (+ (var-get multisig-counter) u1))
    )
    (asserts! (check-asset-presence asset-key) ERR_NOT_FOUND)
    (asserts! (is-eq (get controller asset-info) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len action-name) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len action-name) u33) ERR_SIZE_VIOLATION)
    (asserts! (> sigs-needed u0) ERR_VALUE_BOUNDS)
    (asserts! (<= sigs-needed (len approvers-list)) ERR_VALUE_BOUNDS)
    (asserts! (> (len approvers-list) u0) ERR_SIZE_VIOLATION)
    (asserts! (<= (len approvers-list) u5) ERR_SIZE_VIOLATION)

    (map-insert signature-proposals
      { proposal-key: proposal-key }
      {
        target-asset: asset-key,
        action-name: action-name,
        proposer: tx-sender,
        sigs-needed: sigs-needed,
        sigs-obtained: u0,
        approvers-list: approvers-list,
        proposed-at: block-height,
        completed: false
      }
    )

    (var-set multisig-counter proposal-key)
    (ok proposal-key)
  )
)


