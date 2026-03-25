;; titanium-custody-rail

;; Operational error codes
(define-constant ERR_VAULT_ENTRY_MISSING (err u401))
(define-constant ERR_VAULT_ENTRY_EXISTS (err u402))
(define-constant ERR_PARAMETER_OUT_OF_RANGE (err u403))
(define-constant ERR_VALUE_CONSTRAINT_FAILED (err u404))
(define-constant ERR_SENDER_NOT_AUTHORIZED (err u405))
(define-constant ERR_OWNERSHIP_VERIFICATION_FAILED (err u406))
(define-constant ERR_ACCESS_TIER_INSUFFICIENT (err u400))
(define-constant ERR_METADATA_FORMAT_INVALID (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))


;; Permission control mapping
(define-map access-permissions
  { entry-identifier: uint, authorized-principal: principal }
  { permission-active: bool }
)

;; Compliance checkpoint storage
(define-map compliance-checkpoints
  { entry-identifier: uint }
  {
    checkpoint-block: uint,
    inspector-address: principal,
    compliance-rating: uint,
    status-active: bool
  }
)

;; Incident documentation storage
(define-map incident-records
  { entry-identifier: uint, incident-block: uint }
  {
    priority-level: uint,
    incident-details: (string-ascii 128),
    protocol-code: (string-ascii 16),
    incident-type: (string-ascii 32),
    reporter-address: principal,
    affected-owner: principal,
    incident-status: (string-ascii 16)
  }
)
;; System administrator principal
(define-constant administrative-principal tx-sender)

;; Entry counter for unique identification
(define-data-var entry-counter uint u0)

;; Core vault entry storage structure
(define-map vault-entries
  { entry-identifier: uint }
  {
    asset-name: (string-ascii 64),
    owner-address: principal,
    asset-quantity: uint,
    block-timestamp: uint,
    content-signature: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Validator for individual metadata tag
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validator for complete metadata tag collection
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Check if vault entry exists
(define-private (entry-exists? (entry-identifier uint))
  (is-some (map-get? vault-entries { entry-identifier: entry-identifier }))
)

;; Verify ownership of vault entry
(define-private (verify-ownership? (entry-identifier uint) (owner-address principal))
  (match (map-get? vault-entries { entry-identifier: entry-identifier })
    vault-data (is-eq (get owner-address vault-data) owner-address)
    false
  )
)

;; Extract quantity value from vault entry
(define-private (get-quantity-value (entry-identifier uint))
  (default-to u0
    (get asset-quantity
      (map-get? vault-entries { entry-identifier: entry-identifier })
    )
  )
)

;; Process individual permission modification
(define-private (modify-single-permission 
  (entry-identifier uint) 
  (authorized-principal principal) 
  (grant-permission bool)
)
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) false))
    )
    (if (and 
          (entry-exists? entry-identifier)
          (is-eq (get owner-address vault-data) tx-sender)
        )
      (begin
        (if grant-permission
          (map-set access-permissions
            { entry-identifier: entry-identifier, authorized-principal: authorized-principal }
            { permission-active: true }
          )
          (map-set access-permissions
            { entry-identifier: entry-identifier, authorized-principal: authorized-principal }
            { permission-active: false }
          )
        )
        true
      )
      false
    )
  )
)

;; Create new vault entry with comprehensive validation
(define-public (create-vault-entry 
  (asset-name (string-ascii 64))
  (asset-quantity uint)
  (content-signature (string-ascii 128))
  (metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-identifier (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len asset-name) u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (< (len asset-name) u65) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (> asset-quantity u0) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (< asset-quantity u1000000000) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (> (len content-signature) u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (< (len content-signature) u129) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (validate-tag-collection metadata-tags) ERR_METADATA_FORMAT_INVALID)

    (map-insert vault-entries
      { entry-identifier: entry-identifier }
      {
        asset-name: asset-name,
        owner-address: tx-sender,
        asset-quantity: asset-quantity,
        block-timestamp: block-height,
        content-signature: content-signature,
        metadata-tags: metadata-tags
      }
    )

    (map-insert access-permissions
      { entry-identifier: entry-identifier, authorized-principal: tx-sender }
      { permission-active: true }
    )

    (var-set entry-counter entry-identifier)
    (ok entry-identifier)
  )
)

;; Modify existing vault entry parameters
(define-public (modify-vault-entry 
  (entry-identifier uint)
  (new-asset-name (string-ascii 64))
  (new-quantity uint)
  (new-signature (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_VAULT_ENTRY_MISSING))
    )
    (asserts! (entry-exists? entry-identifier) ERR_VAULT_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address vault-data) tx-sender) ERR_SENDER_NOT_AUTHORIZED)
    (asserts! (> (len new-asset-name) u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (< (len new-asset-name) u65) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (> new-quantity u0) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (< new-quantity u1000000000) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (> (len new-signature) u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (< (len new-signature) u129) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (validate-tag-collection new-tags) ERR_METADATA_FORMAT_INVALID)

    (map-set vault-entries
      { entry-identifier: entry-identifier }
      (merge vault-data { 
        asset-name: new-asset-name, 
        asset-quantity: new-quantity, 
        content-signature: new-signature, 
        metadata-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to new principal
(define-public (transfer-ownership (entry-identifier uint) (new-owner principal))
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_VAULT_ENTRY_MISSING))
    )
    (asserts! (entry-exists? entry-identifier) ERR_VAULT_ENTRY_MISSING)
    (asserts! (is-eq (get owner-address vault-data) tx-sender) ERR_SENDER_NOT_AUTHORIZED)

    (map-set vault-entries
      { entry-identifier: entry-identifier }
      (merge vault-data { owner-address: new-owner })
    )
    (ok true)
  )
)

;; Execute compliance assessment with metric evaluation
(define-public (execute-compliance-assessment 
  (entry-identifier uint)
  (assessment-metrics (list 5 uint))
)
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_VAULT_ENTRY_MISSING))
      (metric-count (len assessment-metrics))
      (owner-address (get owner-address vault-data))
      (entry-age (- block-height (get block-timestamp vault-data)))
    )
    (asserts! (entry-exists? entry-identifier) ERR_VAULT_ENTRY_MISSING)
    (asserts! (> metric-count u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (<= metric-count u5) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (or 
      (is-eq owner-address tx-sender)
      (is-eq administrative-principal tx-sender)
    ) ERR_SENDER_NOT_AUTHORIZED)

    (let
      (
        (total-metrics (fold + assessment-metrics u0))
        (age-penalty (if (> entry-age u1000) u10 u0))
        (quantity-bonus (if (> (get asset-quantity vault-data) u1000) u5 u0))
        (tag-bonus (if (> (len (get metadata-tags vault-data)) u3) u3 u0))
        (final-rating (- (+ total-metrics quantity-bonus tag-bonus) age-penalty))
      )
      (asserts! (>= final-rating u10) ERR_VALUE_CONSTRAINT_FAILED)

      (map-set compliance-checkpoints
        { entry-identifier: entry-identifier }
        {
          checkpoint-block: block-height,
          inspector-address: tx-sender,
          compliance-rating: final-rating,
          status-active: true
        }
      )

      (ok {
        security-score: final-rating,
        validation-passed: true,
        validation-block: block-height,
        next-validation-due: (+ block-height u2000)
      })
    )
  )
)

;; Batch process permission modifications
(define-public (batch-modify-permissions 
  (entry-identifiers (list 20 uint)) 
  (authorized-principals (list 20 principal)) 
  (permission-flags (list 20 bool))
)
  (let
    (
      (entries-count (len entry-identifiers))
      (principals-count (len authorized-principals))
      (flags-count (len permission-flags))
    )
    (asserts! (> entries-count u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (<= entries-count u20) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (is-eq entries-count principals-count) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (is-eq entries-count flags-count) ERR_PARAMETER_OUT_OF_RANGE)

    (ok (map modify-single-permission 
      entry-identifiers 
      authorized-principals 
      permission-flags
    ))
  )
)

;; Verify content integrity through signature comparison
(define-public (verify-content-integrity (entry-identifier uint) (reference-signature (string-ascii 128)))
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_VAULT_ENTRY_MISSING))
      (stored-signature (get content-signature vault-data))
      (stored-quantity (get asset-quantity vault-data))
      (stored-timestamp (get block-timestamp vault-data))
    )
    (asserts! (entry-exists? entry-identifier) ERR_VAULT_ENTRY_MISSING)
    (asserts! (> (len reference-signature) u0) ERR_PARAMETER_OUT_OF_RANGE)
    (asserts! (< (len reference-signature) u129) ERR_PARAMETER_OUT_OF_RANGE)

    (asserts! (is-eq stored-signature reference-signature) ERR_PARAMETER_OUT_OF_RANGE)

    (asserts! (> stored-quantity u0) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (> stored-timestamp u0) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (<= stored-timestamp block-height) ERR_VALUE_CONSTRAINT_FAILED)

    (ok {
      verified: true,
      entry-weight: stored-quantity,
      verification-block: block-height,
      signature-match: true
    })
  )
)

;; Validate tiered access permissions
(define-public (validate-tiered-access (entry-identifier uint) (authorized-principal principal) (required-tier uint))
  (let
    (
      (vault-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_VAULT_ENTRY_MISSING))
      (permission-data (map-get? access-permissions { entry-identifier: entry-identifier, authorized-principal: authorized-principal }))
    )
    (asserts! (entry-exists? entry-identifier) ERR_VAULT_ENTRY_MISSING)
    (asserts! (> required-tier u0) ERR_VALUE_CONSTRAINT_FAILED)
    (asserts! (<= required-tier u5) ERR_VALUE_CONSTRAINT_FAILED)

    (if (is-eq (get owner-address vault-data) authorized-principal)
      (ok u5)
      (match permission-data
        permission-entry
          (if (get permission-active permission-entry)
            (ok u3)
            ERR_PERMISSION_DENIED
          )
        ERR_PERMISSION_DENIED
      )
    )
  )
)

