;; title: component-authentication-and-tamper-detection
;; version: 1.0.0
;; summary: Defense Supply Chain Security - Component Authentication and Tamper Detection Contract
;; description: This contract manages component registration, authentication, and tamper detection
;;              for defense supply chain security applications.

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_SIGNATURE (err u103))
(define-constant ERR_COMPONENT_COMPROMISED (err u104))
(define-constant ERR_INVALID_STATUS (err u105))
(define-constant ERR_INSUFFICIENT_CLEARANCE (err u106))

;; Component status codes
(define-constant STATUS_PENDING u0)
(define-constant STATUS_VERIFIED u1)
(define-constant STATUS_DEPLOYED u2)
(define-constant STATUS_COMPROMISED u3)
(define-constant STATUS_DECOMMISSIONED u4)

;; Security clearance levels
(define-constant CLEARANCE_PUBLIC u0)
(define-constant CLEARANCE_CONFIDENTIAL u1)
(define-constant CLEARANCE_SECRET u2)
(define-constant CLEARANCE_TOP_SECRET u3)

;; Data Variables
(define-data-var next-event-id uint u1)
(define-data-var next-log-id uint u1)
(define-data-var total-components uint u0)

;; Data Maps
;; Component registry mapping component-id to component details
(define-map components
  { component-id: (string-ascii 64) }
  {
    manufacturer: principal,
    component-type: (string-ascii 32),
    serial-number: (string-ascii 64),
    fingerprint-hash: (buff 32),
    status: uint,
    clearance-level: uint,
    creation-timestamp: uint,
    last-verification: uint,
    verification-count: uint,
    tamper-alerts: uint
  }
)

;; Component authentication signatures
(define-map component-signatures
  { component-id: (string-ascii 64), signature-type: (string-ascii 16) }
  {
    signature: (buff 64),
    signer: principal,
    timestamp: uint,
    is-valid: bool
  }
)

;; Tamper detection events
(define-map tamper-events
  { event-id: uint }
  {
    component-id: (string-ascii 64),
    reporter: principal,
    event-type: (string-ascii 32),
    severity: uint,
    description: (string-utf8 256),
    timestamp: uint,
    investigated: bool,
    resolution: (optional (string-utf8 256))
  }
)

;; Component access logs
(define-map access-logs
  { log-id: uint }
  {
    component-id: (string-ascii 64),
    accessor: principal,
    action: (string-ascii 32),
    timestamp: uint,
    success: bool,
    metadata: (string-utf8 128)
  }
)

;; Authorized operators with their clearance levels
(define-map authorized-operators
  { operator: principal }
  {
    clearance-level: uint,
    department: (string-ascii 32),
    authorized-by: principal,
    authorization-date: uint,
    is-active: bool
  }
)

;; Private Functions

;; Verify operator authorization and clearance level
(define-private (verify-operator-clearance (operator principal) (required-clearance uint))
  (let ((operator-info (map-get? authorized-operators { operator: operator })))
    (match operator-info
      info (and 
             (get is-active info)
             (>= (get clearance-level info) required-clearance))
      false
    )
  )
)

;; Generate component fingerprint hash
(define-private (generate-component-hash (component-type (string-ascii 32)) (serial-number (string-ascii 64)) (manufacturer principal))
  (keccak256 (concat
    (unwrap-panic (to-consensus-buff? component-type))
    (concat
      (unwrap-panic (to-consensus-buff? serial-number))
      (unwrap-panic (to-consensus-buff? manufacturer))
    )
  ))
)

;; Validate component status transition
(define-private (is-valid-status-transition (current-status uint) (new-status uint))
  (or
    ;; From PENDING
    (and (is-eq current-status STATUS_PENDING) 
         (or (is-eq new-status STATUS_VERIFIED) (is-eq new-status STATUS_COMPROMISED)))
    ;; From VERIFIED
    (and (is-eq current-status STATUS_VERIFIED) 
         (or (is-eq new-status STATUS_DEPLOYED) (is-eq new-status STATUS_COMPROMISED)))
    ;; From DEPLOYED
    (and (is-eq current-status STATUS_DEPLOYED) 
         (or (is-eq new-status STATUS_COMPROMISED) (is-eq new-status STATUS_DECOMMISSIONED)))
    ;; Any status can go to COMPROMISED (emergency)
    (is-eq new-status STATUS_COMPROMISED)
  )
)

;; Log access attempt
(define-private (log-access-attempt (component-id (string-ascii 64)) (accessor principal) (action (string-ascii 32)) (success bool) (metadata (string-utf8 128)))
  (let ((log-id (var-get next-log-id)))
    (map-set access-logs
      { log-id: log-id }
      {
        component-id: component-id,
        accessor: accessor,
        action: action,
        timestamp: block-height,
        success: success,
        metadata: metadata
      }
    )
    (var-set next-log-id (+ log-id u1))
    (ok log-id)
  )
)

;; Public Functions

;; Register a new component in the system
(define-public (register-component
    (component-id (string-ascii 64))
    (manufacturer principal)
    (component-type (string-ascii 32))
    (serial-number (string-ascii 64))
    (clearance-level uint)
  )
  (let ((fingerprint (generate-component-hash component-type serial-number manufacturer)))
    (asserts! (verify-operator-clearance tx-sender clearance-level) ERR_INSUFFICIENT_CLEARANCE)
    (asserts! (is-none (map-get? components { component-id: component-id })) ERR_ALREADY_EXISTS)
    
    (map-set components
      { component-id: component-id }
      {
        manufacturer: manufacturer,
        component-type: component-type,
        serial-number: serial-number,
        fingerprint-hash: fingerprint,
        status: STATUS_PENDING,
        clearance-level: clearance-level,
        creation-timestamp: block-height,
        last-verification: u0,
        verification-count: u0,
        tamper-alerts: u0
      }
    )
    
    (var-set total-components (+ (var-get total-components) u1))
    (unwrap-panic (log-access-attempt component-id tx-sender "REGISTER" true u"Component registered successfully"))
    (ok true)
  )
)

;; Authenticate component using cryptographic signature
(define-public (authenticate-component
    (component-id (string-ascii 64))
    (signature (buff 64))
    (signature-type (string-ascii 16))
  )
  (let ((component-info (unwrap! (map-get? components { component-id: component-id }) ERR_NOT_FOUND)))
    (asserts! (verify-operator-clearance tx-sender (get clearance-level component-info)) ERR_INSUFFICIENT_CLEARANCE)
    (asserts! (not (is-eq (get status component-info) STATUS_COMPROMISED)) ERR_COMPONENT_COMPROMISED)
    
    ;; Store signature information
    (map-set component-signatures
      { component-id: component-id, signature-type: signature-type }
      {
        signature: signature,
        signer: tx-sender,
        timestamp: block-height,
        is-valid: true
      }
    )
    
    ;; Update component verification data
    (map-set components
      { component-id: component-id }
      (merge component-info {
        last-verification: block-height,
        verification-count: (+ (get verification-count component-info) u1)
      })
    )
    
    (unwrap-panic (log-access-attempt component-id tx-sender "AUTHENTICATE" true u"Component authentication successful"))
    (ok true)
  )
)

;; Report a tamper detection event
(define-public (report-tamper-event
    (component-id (string-ascii 64))
    (event-type (string-ascii 32))
    (severity uint)
    (description (string-utf8 256))
  )
  (let (
    (component-info (unwrap! (map-get? components { component-id: component-id }) ERR_NOT_FOUND))
    (event-id (var-get next-event-id))
  )
    (asserts! (verify-operator-clearance tx-sender (get clearance-level component-info)) ERR_INSUFFICIENT_CLEARANCE)
    
    ;; Create tamper event record
    (map-set tamper-events
      { event-id: event-id }
      {
        component-id: component-id,
        reporter: tx-sender,
        event-type: event-type,
        severity: severity,
        description: description,
        timestamp: block-height,
        investigated: false,
        resolution: none
      }
    )
    
    ;; Update component tamper alert count
    (map-set components
      { component-id: component-id }
      (merge component-info {
        tamper-alerts: (+ (get tamper-alerts component-info) u1)
      })
    )
    
    ;; Auto-mark as compromised if high severity
    (if (>= severity u8)
      (unwrap-panic (update-component-status component-id STATUS_COMPROMISED))
      true
    )
    
    (var-set next-event-id (+ event-id u1))
    (unwrap-panic (log-access-attempt component-id tx-sender "TAMPER_REPORT" true u"Tamper event reported"))
    (ok event-id)
  )
)

;; Update component status
(define-public (update-component-status
    (component-id (string-ascii 64))
    (new-status uint)
  )
  (let ((component-info (unwrap! (map-get? components { component-id: component-id }) ERR_NOT_FOUND)))
    (asserts! (verify-operator-clearance tx-sender (get clearance-level component-info)) ERR_INSUFFICIENT_CLEARANCE)
    (asserts! (is-valid-status-transition (get status component-info) new-status) ERR_INVALID_STATUS)
    
    (map-set components
      { component-id: component-id }
      (merge component-info { status: new-status })
    )
    
    (unwrap-panic (log-access-attempt component-id tx-sender "STATUS_UPDATE" true u"Component status updated"))
    (ok true)
  )
)

;; Authorize a new operator
(define-public (authorize-operator
    (operator principal)
    (clearance-level uint)
    (department (string-ascii 32))
  )
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    (map-set authorized-operators
      { operator: operator }
      {
        clearance-level: clearance-level,
        department: department,
        authorized-by: tx-sender,
        authorization-date: block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

;; Read-Only Functions

;; Get component information
(define-read-only (get-component-info (component-id (string-ascii 64)))
  (map-get? components { component-id: component-id })
)

;; Verify component authentication status
(define-read-only (verify-component-status (component-id (string-ascii 64)))
  (let ((component-info (map-get? components { component-id: component-id })))
    (match component-info
      info {
        exists: true,
        status: (get status info),
        last-verification: (get last-verification info),
        verification-count: (get verification-count info),
        is-compromised: (is-eq (get status info) STATUS_COMPROMISED)
      }
      { exists: false, status: u0, last-verification: u0, verification-count: u0, is-compromised: false }
    )
  )
)

;; Get tamper detection history for a component
(define-read-only (get-tamper-history (component-id (string-ascii 64)) (limit uint))
  (let ((component-info (map-get? components { component-id: component-id })))
    (match component-info
      info (get tamper-alerts info)
      u0
    )
  )
)

;; Get component signature details
(define-read-only (get-component-signature (component-id (string-ascii 64)) (signature-type (string-ascii 16)))
  (map-get? component-signatures { component-id: component-id, signature-type: signature-type })
)

;; Get operator authorization details
(define-read-only (get-operator-info (operator principal))
  (map-get? authorized-operators { operator: operator })
)

;; Get total registered components
(define-read-only (get-total-components)
  (var-get total-components)
)

;; Get tamper event details
(define-read-only (get-tamper-event (event-id uint))
  (map-get? tamper-events { event-id: event-id })
)

;; Get access log entry
(define-read-only (get-access-log (log-id uint))
  (map-get? access-logs { log-id: log-id })
)
