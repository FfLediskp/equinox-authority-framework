;; equinox-authority-framework


;; ========================================
;; ERROR CODES REGISTRY
;; ========================================
(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_ENTRY_DUPLICATE (err u402))
(define-constant ERR_INVALID_LABEL (err u403))
(define-constant ERR_INVALID_METRICS (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_INVALID_SECTOR (err u406))
(define-constant ERR_BLOCKED_OPERATION (err u407))
(define-constant ERR_NO_CLEARANCE (err u408))
(define-constant ERR_INVALID_TOKEN (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_MONITORED (err u411))
(define-constant ERR_NOT_MONITORED (err u412))

;; ========================================
;; PROTOCOL AUTHORITY
;; ========================================
(define-constant PROTOCOL_OVERSEER tx-sender)

;; ========================================
;; STATE MANAGEMENT VARIABLES
;; ========================================
(define-data-var entry-sequence-number uint u0)

;; ========================================
;; AUTHORIZATION MAPPINGS
;; ========================================

(define-map clearance-registry
  { entry-id: uint, entity-addr: principal }
  { 
    clearance-active: bool,
    granter-addr: principal,
    grant-height: uint
  }
)

(define-map custodian-monitors
  { custodian-addr: principal, entry-id: uint }
  {
    monitor-start: uint,
    monitor-update: uint
  }
)

;; ========================================
;; PRIMARY RECORD STORAGE
;; ========================================

(define-map celestial-entries
  { entry-id: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    mass-value: uint,
    creation-height: uint,
    sector-code: (string-ascii 32),
    metadata-text: (string-ascii 128),
    classification-array: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; RECORD CREATION INTERFACE
;; ========================================

(define-public (create-celestial-entry (label (string-ascii 64)) (mass uint) (sector (string-ascii 32)) 
                                       (metadata (string-ascii 128)) (classifications (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entry-sequence-number) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len label) u65) ERR_INVALID_LABEL)
    (asserts! (> (len metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len metadata) u129) ERR_INVALID_LABEL)
    (asserts! (> mass u0) ERR_INVALID_METRICS)
    (asserts! (< mass u1000000000) ERR_INVALID_METRICS)
    (asserts! (> (len sector) u0) ERR_INVALID_SECTOR)
    (asserts! (< (len sector) u33) ERR_INVALID_SECTOR)
    (asserts! (classification-array-valid? classifications) ERR_INVALID_LABEL)

    (map-insert celestial-entries
      { entry-id: next-id }
      {
        entry-label: label,
        custodian-address: tx-sender,
        mass-value: mass,
        creation-height: block-height,
        sector-code: sector,
        metadata-text: metadata,
        classification-array: classifications
      }
    )

    (map-insert clearance-registry
      { entry-id: next-id, entity-addr: tx-sender }
      { 
        clearance-active: true,
        granter-addr: tx-sender,
        grant-height: block-height
      }
    )
    (var-set entry-sequence-number next-id)
    (ok next-id)
  )
)

;; ========================================
;; RECORD MODIFICATION INTERFACE
;; ========================================

(define-public (update-entry-fields (eid uint) (new-label (string-ascii 64)) (new-mass uint) 
                                    (new-sector (string-ascii 32)) (new-metadata (string-ascii 128)) 
                                    (new-classifications (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-label) u65) ERR_INVALID_LABEL)
    (asserts! (> (len new-metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-metadata) u129) ERR_INVALID_LABEL)
    (asserts! (> new-mass u0) ERR_INVALID_METRICS)
    (asserts! (< new-mass u1000000000) ERR_INVALID_METRICS)
    (asserts! (> (len new-sector) u0) ERR_INVALID_SECTOR)
    (asserts! (< (len new-sector) u33) ERR_INVALID_SECTOR)
    (asserts! (classification-array-valid? new-classifications) ERR_INVALID_LABEL)

    (map-set celestial-entries
      { entry-id: eid }
      (merge entry-data { 
        entry-label: new-label, 
        mass-value: new-mass, 
        sector-code: new-sector, 
        metadata-text: new-metadata, 
        classification-array: new-classifications 
      })
    )
    (ok true)
  )
)

;; ========================================
;; CUSTODIAN REASSIGNMENT INTERFACE
;; ========================================

(define-public (reassign-custodian (eid uint) (successor principal))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (entity-is-custodian? eid tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq successor tx-sender)) ERR_INVALID_TOKEN)
    (asserts! (address-is-valid? successor) ERR_INVALID_ADDRESS)

    (map-set celestial-entries
      { entry-id: eid }
      (merge entry-data { custodian-address: successor })
    )

    (map-set clearance-registry
      { entry-id: eid, entity-addr: successor }
      {
        clearance-active: true,
        granter-addr: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; AUTHORIZATION REVOCATION INTERFACE
;; ========================================

(define-public (remove-clearance (eid uint) (entity principal))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
      (clearance-data (unwrap! (map-get? clearance-registry { entry-id: eid, entity-addr: entity }) ERR_PERMISSION_DENIED))
    )
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (entity-is-custodian? eid tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq entity tx-sender)) ERR_INVALID_TOKEN)

    (map-delete clearance-registry { entry-id: eid, entity-addr: entity })
    (if (monitor-is-active? eid entity)
      (map-delete custodian-monitors { custodian-addr: entity, entry-id: eid })
      true
    )
    (ok true)
  )
)

;; ========================================
;; INTEGRITY AUDIT INTERFACE
;; ========================================

(define-public (verify-entry-integrity (eid uint))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
      (custodian-clearance (map-get? clearance-registry { entry-id: eid, entity-addr: (get custodian-address entry-data) }))
    )
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (entity-is-custodian? eid tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some custodian-clearance) ERR_NO_CLEARANCE)
    (asserts! (and (> (len (get entry-label entry-data)) u0) (< (len (get entry-label entry-data)) u65)) ERR_INVALID_LABEL)
    (asserts! (and (> (get mass-value entry-data) u0) (< (get mass-value entry-data) u1000000000)) ERR_INVALID_METRICS)
    (asserts! (and (> (len (get sector-code entry-data)) u0) (< (len (get sector-code entry-data)) u33)) ERR_INVALID_SECTOR)
    (asserts! (and (> (len (get metadata-text entry-data)) u0) (< (len (get metadata-text entry-data)) u129)) ERR_INVALID_LABEL)
    (asserts! (classification-array-valid? (get classification-array entry-data)) ERR_INVALID_LABEL)

    (ok true)
  )
)

;; ========================================
;; SECURITY PROTOCOL EXECUTION
;; ========================================

(define-public (execute-security-protocol (eid uint) (auth-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
      (clearance-data (unwrap! (map-get? clearance-registry { entry-id: eid, entity-addr: tx-sender }) ERR_NO_CLEARANCE))
      (computed-hash (+ eid block-height (get mass-value entry-data)))
    )
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (entity-has-clearance? eid tx-sender) ERR_NO_CLEARANCE)
    (asserts! (> (len operation-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len operation-type) u33) ERR_INVALID_LABEL)
    (asserts! (> auth-code u0) ERR_INVALID_TOKEN)

    (asserts! (is-eq (mod computed-hash u1000) (mod auth-code u1000)) ERR_INVALID_TOKEN)

    (map-set clearance-registry
      { entry-id: eid, entity-addr: tx-sender }
      (merge clearance-data { grant-height: block-height })
    )

    (ok computed-hash)
  )
)


;; ========================================
;; VALIDATION HELPER FUNCTIONS
;; ========================================

(define-private (address-is-valid? (entity principal))
  (not (is-eq entity 'ST000000000000000000002AMW42H))
)

(define-private (entry-exists? (eid uint))
  (is-some (map-get? celestial-entries { entry-id: eid }))
)

(define-private (monitor-is-active? (eid uint) (custodian principal))
  (is-some (map-get? custodian-monitors { custodian-addr: custodian, entry-id: eid }))
)

(define-private (entity-is-custodian? (eid uint) (entity principal))
  (match (map-get? celestial-entries { entry-id: eid })
    entry-data (is-eq (get custodian-address entry-data) entity)
    false
  )
)

(define-private (entity-has-clearance? (eid uint) (entity principal))
  (match (map-get? clearance-registry { entry-id: eid, entity-addr: entity })
    clearance-data (get clearance-active clearance-data)
    false
  )
)

;; ========================================
;; CLASSIFICATION VALIDATORS
;; ========================================

(define-private (classification-tag-valid? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (classification-array-valid? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter classification-tag-valid? tags)) (len tags))
  )
)

;; ========================================
;; UTILITY RETRIEVAL FUNCTIONS
;; ========================================

(define-private (get-entry-mass (eid uint))
  (default-to u0 
    (get mass-value 
      (map-get? celestial-entries { entry-id: eid })
    )
  )
)

;; ========================================
;; READ-ONLY QUERY INTERFACE
;; ========================================

(define-read-only (query-clearance-status (eid uint) (entity principal))
  (ok (entity-has-clearance? eid entity))
)

;; ========================================
;; AUDIT TRAIL GENERATION
;; ========================================

(define-public (create-audit-record (eid uint) (action-type (string-ascii 32)) (action-details (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (entity-has-clearance? eid tx-sender) ERR_NO_CLEARANCE)
    (asserts! (> (len action-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len action-type) u33) ERR_INVALID_LABEL)
    (asserts! (> (len action-details) u0) ERR_INVALID_LABEL)
    (asserts! (< (len action-details) u97) ERR_INVALID_LABEL)

    (map-set clearance-registry
      { entry-id: eid, entity-addr: tx-sender }
      { 
        clearance-active: true,
        granter-addr: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; EMERGENCY OVERRIDE PROTOCOL
;; ========================================

(define-public (emergency-custodian-override (eid uint) (successor principal) (justification (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? celestial-entries { entry-id: eid }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OVERSEER) ERR_PERMISSION_DENIED)
    (asserts! (entry-exists? eid) ERR_ENTRY_MISSING)
    (asserts! (address-is-valid? successor) ERR_INVALID_ADDRESS)
    (asserts! (> (len justification) u0) ERR_INVALID_LABEL)
    (asserts! (< (len justification) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq successor (get custodian-address entry-data))) ERR_INVALID_TOKEN)

    (map-set celestial-entries
      { entry-id: eid }
      (merge entry-data { custodian-address: successor })
    )

    (map-set clearance-registry
      { entry-id: eid, entity-addr: successor }
      {
        clearance-active: true,
        granter-addr: PROTOCOL_OVERSEER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

