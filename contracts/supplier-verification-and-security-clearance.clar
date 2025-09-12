;; title: supplier-verification-and-security-clearance
;; version: 1.0.0
;; summary: Defense Supply Chain Security - Supplier Verification and Security Clearance Contract
;; description: This contract manages supplier registration, verification, security clearances,
;;              and compliance records for defense supply chain security applications.

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u200))
(define-constant ERR_NOT_FOUND (err u201))
(define-constant ERR_ALREADY_EXISTS (err u202))
(define-constant ERR_INVALID_CLEARANCE (err u203))
(define-constant ERR_CLEARANCE_EXPIRED (err u204))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u205))
(define-constant ERR_COMPLIANCE_VIOLATION (err u206))
(define-constant ERR_INVALID_CREDENTIALS (err u207))

;; Security clearance levels
(define-constant CLEARANCE_PUBLIC u0)
(define-constant CLEARANCE_CONFIDENTIAL u1)
(define-constant CLEARANCE_SECRET u2)
(define-constant CLEARANCE_TOP_SECRET u3)

;; Supplier status codes
(define-constant STATUS_PENDING u0)
(define-constant STATUS_VERIFIED u1)
(define-constant STATUS_ACTIVE u2)
(define-constant STATUS_SUSPENDED u3)
(define-constant STATUS_REVOKED u4)
(define-constant STATUS_UNDER_INVESTIGATION u5)

;; Compliance status
(define-constant COMPLIANCE_PENDING u0)
(define-constant COMPLIANCE_APPROVED u1)
(define-constant COMPLIANCE_REJECTED u2)
(define-constant COMPLIANCE_UNDER_REVIEW u3)

;; Data Variables
(define-data-var next-audit-id uint u1)
(define-data-var next-compliance-id uint u1)
(define-data-var total-suppliers uint u0)
(define-data-var clearance-validity-period uint u525600) ;; ~1 year in blocks

;; Data Maps
;; Supplier registry mapping supplier-id to supplier details
(define-map suppliers
  { supplier-id: (string-ascii 64) }
  {
    company-name: (string-utf8 128),
    registration-number: (string-ascii 32),
    contact-principal: principal,
    business-address: (string-utf8 256),
    industry-sector: (string-ascii 32),
    status: uint,
    registration-timestamp: uint,
    last-audit: uint,
    audit-count: uint,
    compliance-score: uint
  }
)

;; Security clearances for suppliers
(define-map security-clearances
  { supplier-id: (string-ascii 64) }
  {
    clearance-level: uint,
    issued-by: principal,
    issue-date: uint,
    expiry-date: uint,
    is-active: bool,
    restrictions: (optional (string-utf8 256)),
    investigation-agency: (string-ascii 64)
  }
)

;; Supplier credentials and certifications
(define-map supplier-credentials
  { supplier-id: (string-ascii 64), credential-type: (string-ascii 32) }
  {
    credential-name: (string-utf8 128),
    issuing-authority: (string-ascii 64),
    issue-date: uint,
    expiry-date: uint,
    credential-hash: (buff 32),
    is-valid: bool,
    verification-status: uint
  }
)

;; Compliance records tracking
(define-map compliance-records
  { compliance-id: uint }
  {
    supplier-id: (string-ascii 64),
    compliance-type: (string-ascii 32),
    requirement: (string-utf8 256),
    status: uint,
    assessor: principal,
    assessment-date: uint,
    expiry-date: uint,
    evidence-hash: (optional (buff 32)),
    notes: (optional (string-utf8 512))
  }
)

;; Security audit records
(define-map security-audits
  { audit-id: uint }
  {
    supplier-id: (string-ascii 64),
    auditor: principal,
    audit-type: (string-ascii 32),
    start-date: uint,
    completion-date: uint,
    findings: (string-utf8 512),
    risk-level: uint,
    recommendations: (string-utf8 512),
    status: uint
  }
)

;; Authorized clearance officers
(define-map clearance-officers
  { officer: principal }
  {
    department: (string-ascii 32),
    max-clearance-level: uint,
    authorization-date: uint,
    authorized-by: principal,
    is-active: bool
  }
)

;; Supplier access permissions
(define-map access-permissions
  { supplier-id: (string-ascii 64), resource-type: (string-ascii 32) }
  {
    permission-level: uint,
    granted-by: principal,
    grant-date: uint,
    expiry-date: uint,
    conditions: (optional (string-utf8 256))
  }
)

;; Private Functions

;; Verify clearance officer authorization
(define-private (verify-clearance-officer (officer principal) (required-level uint))
  (let ((officer-info (map-get? clearance-officers { officer: officer })))
    (match officer-info
      info (and 
             (get is-active info)
             (>= (get max-clearance-level info) required-level))
      false
    )
  )
)

;; Check if clearance is still valid
(define-private (is-clearance-valid (supplier-id (string-ascii 64)))
  (let ((clearance-info (map-get? security-clearances { supplier-id: supplier-id })))
    (match clearance-info
      info (and 
             (get is-active info)
             (< block-height (get expiry-date info)))
      false
    )
  )
)

;; Calculate compliance score based on records
(define-private (calculate-compliance-score (supplier-id (string-ascii 64)))
  ;; Simplified scoring - in real implementation would aggregate all compliance records
  u75 ;; Default score
)

;; Validate supplier status transition
(define-private (is-valid-supplier-status-transition (current-status uint) (new-status uint))
  (or
    ;; From PENDING
    (and (is-eq current-status STATUS_PENDING) 
         (or (is-eq new-status STATUS_VERIFIED) (is-eq new-status STATUS_REVOKED)))
    ;; From VERIFIED
    (and (is-eq current-status STATUS_VERIFIED) 
         (or (is-eq new-status STATUS_ACTIVE) (is-eq new-status STATUS_SUSPENDED)))
    ;; From ACTIVE
    (and (is-eq current-status STATUS_ACTIVE) 
         (or (is-eq new-status STATUS_SUSPENDED) (is-eq new-status STATUS_UNDER_INVESTIGATION)))
    ;; From SUSPENDED
    (and (is-eq current-status STATUS_SUSPENDED) 
         (or (is-eq new-status STATUS_ACTIVE) (is-eq new-status STATUS_REVOKED)))
    ;; Emergency transitions
    (or (is-eq new-status STATUS_REVOKED) (is-eq new-status STATUS_UNDER_INVESTIGATION))
  )
)

;; Generate credential verification hash
(define-private (generate-credential-hash (credential-name (string-utf8 128)) (issuing-authority (string-ascii 64)) (supplier-id (string-ascii 64)))
  (keccak256 (concat
    (unwrap-panic (to-consensus-buff? credential-name))
    (concat
      (unwrap-panic (to-consensus-buff? issuing-authority))
      (unwrap-panic (to-consensus-buff? supplier-id))
    )
  ))
)

;; Public Functions

;; Register a new supplier in the system
(define-public (register-supplier
    (supplier-id (string-ascii 64))
    (company-name (string-utf8 128))
    (registration-number (string-ascii 32))
    (contact-principal principal)
    (business-address (string-utf8 256))
    (industry-sector (string-ascii 32))
  )
  (begin
    (asserts! (verify-clearance-officer tx-sender CLEARANCE_PUBLIC) ERR_INSUFFICIENT_PERMISSIONS)
    (asserts! (is-none (map-get? suppliers { supplier-id: supplier-id })) ERR_ALREADY_EXISTS)
    
    (map-set suppliers
      { supplier-id: supplier-id }
      {
        company-name: company-name,
        registration-number: registration-number,
        contact-principal: contact-principal,
        business-address: business-address,
        industry-sector: industry-sector,
        status: STATUS_PENDING,
        registration-timestamp: block-height,
        last-audit: u0,
        audit-count: u0,
        compliance-score: u0
      }
    )
    
    (var-set total-suppliers (+ (var-get total-suppliers) u1))
    (ok true)
  )
)

;; Issue security clearance to a supplier
(define-public (issue-security-clearance
    (supplier-id (string-ascii 64))
    (clearance-level uint)
    (investigation-agency (string-ascii 64))
    (restrictions (optional (string-utf8 256)))
  )
  (let ((supplier-info (unwrap! (map-get? suppliers { supplier-id: supplier-id }) ERR_NOT_FOUND)))
    (asserts! (verify-clearance-officer tx-sender clearance-level) ERR_INSUFFICIENT_PERMISSIONS)
    (asserts! (<= clearance-level CLEARANCE_TOP_SECRET) ERR_INVALID_CLEARANCE)
    
    (map-set security-clearances
      { supplier-id: supplier-id }
      {
        clearance-level: clearance-level,
        issued-by: tx-sender,
        issue-date: block-height,
        expiry-date: (+ block-height (var-get clearance-validity-period)),
        is-active: true,
        restrictions: restrictions,
        investigation-agency: investigation-agency
      }
    )
    (ok true)
  )
)

;; Verify supplier credentials
(define-public (verify-supplier-credentials
    (supplier-id (string-ascii 64))
    (credential-type (string-ascii 32))
    (credential-name (string-utf8 128))
    (issuing-authority (string-ascii 64))
    (expiry-date uint)
  )
  (let (
    (supplier-info (unwrap! (map-get? suppliers { supplier-id: supplier-id }) ERR_NOT_FOUND))
    (credential-hash (generate-credential-hash credential-name issuing-authority supplier-id))
  )
    (asserts! (verify-clearance-officer tx-sender CLEARANCE_CONFIDENTIAL) ERR_INSUFFICIENT_PERMISSIONS)
    (asserts! (is-clearance-valid supplier-id) ERR_CLEARANCE_EXPIRED)
    
    (map-set supplier-credentials
      { supplier-id: supplier-id, credential-type: credential-type }
      {
        credential-name: credential-name,
        issuing-authority: issuing-authority,
        issue-date: block-height,
        expiry-date: expiry-date,
        credential-hash: credential-hash,
        is-valid: true,
        verification-status: COMPLIANCE_APPROVED
      }
    )
    (ok true)
  )
)

;; Update supplier status
(define-public (update-supplier-status
    (supplier-id (string-ascii 64))
    (new-status uint)
  )
  (let ((supplier-info (unwrap! (map-get? suppliers { supplier-id: supplier-id }) ERR_NOT_FOUND)))
    (asserts! (verify-clearance-officer tx-sender CLEARANCE_SECRET) ERR_INSUFFICIENT_PERMISSIONS)
    (asserts! (is-valid-supplier-status-transition (get status supplier-info) new-status) ERR_INVALID_CLEARANCE)
    
    (map-set suppliers
      { supplier-id: supplier-id }
      (merge supplier-info { status: new-status })
    )
    (ok true)
  )
)

;; Create compliance record
(define-public (create-compliance-record
    (supplier-id (string-ascii 64))
    (compliance-type (string-ascii 32))
    (requirement (string-utf8 256))
    (status uint)
    (expiry-date uint)
    (evidence-hash (optional (buff 32)))
    (notes (optional (string-utf8 512)))
  )
  (let (
    (supplier-info (unwrap! (map-get? suppliers { supplier-id: supplier-id }) ERR_NOT_FOUND))
    (compliance-id (var-get next-compliance-id))
  )
    (asserts! (verify-clearance-officer tx-sender CLEARANCE_CONFIDENTIAL) ERR_INSUFFICIENT_PERMISSIONS)
    
    (map-set compliance-records
      { compliance-id: compliance-id }
      {
        supplier-id: supplier-id,
        compliance-type: compliance-type,
        requirement: requirement,
        status: status,
        assessor: tx-sender,
        assessment-date: block-height,
        expiry-date: expiry-date,
        evidence-hash: evidence-hash,
        notes: notes
      }
    )
    
    (var-set next-compliance-id (+ compliance-id u1))
    (ok compliance-id)
  )
)

;; Conduct security audit
(define-public (conduct-security-audit
    (supplier-id (string-ascii 64))
    (audit-type (string-ascii 32))
    (findings (string-utf8 512))
    (risk-level uint)
    (recommendations (string-utf8 512))
  )
  (let (
    (supplier-info (unwrap! (map-get? suppliers { supplier-id: supplier-id }) ERR_NOT_FOUND))
    (audit-id (var-get next-audit-id))
  )
    (asserts! (verify-clearance-officer tx-sender CLEARANCE_SECRET) ERR_INSUFFICIENT_PERMISSIONS)
    
    (map-set security-audits
      { audit-id: audit-id }
      {
        supplier-id: supplier-id,
        auditor: tx-sender,
        audit-type: audit-type,
        start-date: block-height,
        completion-date: block-height,
        findings: findings,
        risk-level: risk-level,
        recommendations: recommendations,
        status: COMPLIANCE_APPROVED
      }
    )
    
    ;; Update supplier audit information
    (map-set suppliers
      { supplier-id: supplier-id }
      (merge supplier-info {
        last-audit: block-height,
        audit-count: (+ (get audit-count supplier-info) u1)
      })
    )
    
    (var-set next-audit-id (+ audit-id u1))
    (ok audit-id)
  )
)

;; Revoke supplier access
(define-public (revoke-supplier-access
    (supplier-id (string-ascii 64))
    (reason (string-utf8 256))
  )
  (let ((supplier-info (unwrap! (map-get? suppliers { supplier-id: supplier-id }) ERR_NOT_FOUND)))
    (asserts! (verify-clearance-officer tx-sender CLEARANCE_TOP_SECRET) ERR_INSUFFICIENT_PERMISSIONS)
    
    ;; Revoke security clearance
    (match (map-get? security-clearances { supplier-id: supplier-id })
      clearance-info (map-set security-clearances
                       { supplier-id: supplier-id }
                       (merge clearance-info { is-active: false }))
      true
    )
    
    ;; Update supplier status to revoked
    (map-set suppliers
      { supplier-id: supplier-id }
      (merge supplier-info { status: STATUS_REVOKED })
    )
    (ok true)
  )
)

;; Authorize clearance officer
(define-public (authorize-clearance-officer
    (officer principal)
    (department (string-ascii 32))
    (max-clearance-level uint)
  )
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    (map-set clearance-officers
      { officer: officer }
      {
        department: department,
        max-clearance-level: max-clearance-level,
        authorization-date: block-height,
        authorized-by: tx-sender,
        is-active: true
      }
    )
    (ok true)
  )
)

;; Read-Only Functions

;; Get supplier information
(define-read-only (get-supplier-info (supplier-id (string-ascii 64)))
  (map-get? suppliers { supplier-id: supplier-id })
)

;; Get security clearance details
(define-read-only (get-security-clearance (supplier-id (string-ascii 64)))
  (map-get? security-clearances { supplier-id: supplier-id })
)

;; Check clearance level for supplier
(define-read-only (check-clearance-level (supplier-id (string-ascii 64)))
  (let ((clearance-info (map-get? security-clearances { supplier-id: supplier-id })))
    (match clearance-info
      info {
        has-clearance: true,
        clearance-level: (get clearance-level info),
        is-active: (get is-active info),
        is-expired: (>= block-height (get expiry-date info))
      }
      { has-clearance: false, clearance-level: u0, is-active: false, is-expired: true }
    )
  )
)

;; Get compliance record
(define-read-only (get-compliance-record (compliance-id uint))
  (map-get? compliance-records { compliance-id: compliance-id })
)

;; Get supplier credentials
(define-read-only (get-supplier-credentials (supplier-id (string-ascii 64)) (credential-type (string-ascii 32)))
  (map-get? supplier-credentials { supplier-id: supplier-id, credential-type: credential-type })
)

;; Get security audit details
(define-read-only (get-security-audit (audit-id uint))
  (map-get? security-audits { audit-id: audit-id })
)

;; Get clearance officer info
(define-read-only (get-clearance-officer-info (officer principal))
  (map-get? clearance-officers { officer: officer })
)

;; Get total registered suppliers
(define-read-only (get-total-suppliers)
  (var-get total-suppliers)
)

;; Get supplier compliance summary
(define-read-only (get-compliance-summary (supplier-id (string-ascii 64)))
  (let ((supplier-info (map-get? suppliers { supplier-id: supplier-id })))
    (match supplier-info
      info {
        supplier-exists: true,
        status: (get status info),
        compliance-score: (get compliance-score info),
        last-audit: (get last-audit info),
        total-audits: (get audit-count info)
      }
      { supplier-exists: false, status: u0, compliance-score: u0, last-audit: u0, total-audits: u0 }
    )
  )
)
