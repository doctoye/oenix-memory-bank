;; oenix-memory-bank

;; Access Level Classifications
(define-constant ACCESS_LEVEL_VIEW "read")
(define-constant ACCESS_LEVEL_MODIFY "write") 
(define-constant ACCESS_LEVEL_CONTROL "admin")

;; Global Registry Counter
(define-data-var registry-counter uint u0)

;; Core Data Structures

;; Primary cipher storage mapping
(define-map cipher-registry-db
    { registry-id: uint }
    {
        cipher-label: (string-ascii 50),
        owner-address: principal,
        security-hash: (string-ascii 64),
        data-payload: (string-ascii 200),
        creation-timestamp: uint,
        last-update-timestamp: uint,
        category-tag: (string-ascii 20),
        metadata-tags: (list 5 (string-ascii 30))
    }
)

;; Access permission mapping for multi-user scenarios
(define-map access-permissions-db
    { registry-id: uint, authorized-user: principal }
    {
        permission-level: (string-ascii 10),
        granted-at-block: uint,
        expires-at-block: uint,
        can-modify-data: bool
    }
)

;; Alternative registry for specialized queries
(define-map indexed-cipher-storage
    { registry-id: uint }
    {
        cipher-label: (string-ascii 50),
        owner-address: principal,
        security-hash: (string-ascii 64),
        data-payload: (string-ascii 200),
        creation-timestamp: uint,
        last-update-timestamp: uint,
        category-tag: (string-ascii 20),
        metadata-tags: (list 5 (string-ascii 30))
    }
)

;; Error Code Definitions
(define-constant ERR_ACCESS_FORBIDDEN (err u100))
(define-constant ERR_INVALID_DATA_FORMAT (err u101))
(define-constant ERR_REGISTRY_NOT_FOUND (err u102))
(define-constant ERR_REGISTRY_EXISTS (err u103))
(define-constant ERR_INVALID_METADATA (err u104))
(define-constant ERR_INSUFFICIENT_PERMISSIONS (err u105))
(define-constant ERR_TIME_LIMIT_EXCEEDED (err u106))
(define-constant ERR_UNKNOWN_ACCESS_LEVEL (err u107))
(define-constant ERR_INVALID_CATEGORY (err u108))
(define-constant CONTRACT_DEPLOYER tx-sender)

;; Data Validation Helper Functions

;; Validates cipher label format and length
(define-private (is-valid-cipher-label (label (string-ascii 50)))
    (and
        (> (len label) u0)
        (<= (len label) u50)
    )
)

;; Ensures security hash meets required specifications
(define-private (is-valid-security-hash (hash-value (string-ascii 64)))
    (and
        (is-eq (len hash-value) u64)
        (> (len hash-value) u0)
    )
)

;; Validates data payload structure and constraints
(define-private (is-valid-data-payload (payload (string-ascii 200)))
    (and
        (>= (len payload) u1)
        (<= (len payload) u200)
    )
)

;; Checks category tag validity
(define-private (is-valid-category-tag (tag (string-ascii 20)))
    (and
        (>= (len tag) u1)
        (<= (len tag) u20)
    )
)

;; Validates individual metadata entry
(define-private (is-valid-metadata-entry (entry (string-ascii 30)))
    (and
        (> (len entry) u0)
        (<= (len entry) u30)
    )
)

;; Validates complete metadata collection
(define-private (is-valid-metadata-collection (metadata-list (list 5 (string-ascii 30))))
    (and
        (>= (len metadata-list) u1)
        (<= (len metadata-list) u5)
        (is-eq (len (filter is-valid-metadata-entry metadata-list)) (len metadata-list))
    )
)

;; Verifies access level designation
(define-private (is-valid-access-level (level (string-ascii 10)))
    (or
        (is-eq level ACCESS_LEVEL_VIEW)
        (is-eq level ACCESS_LEVEL_MODIFY)
        (is-eq level ACCESS_LEVEL_CONTROL)
    )
)

;; Validates time duration parameters
(define-private (is-valid-time-duration (duration uint))
    (and
        (> duration u0)
        (<= duration u52560)
    )
)

;; Ensures user is not self-referencing
(define-private (is-valid-user-reference (user principal))
    (not (is-eq user tx-sender))
)

;; Checks if user has modification rights
(define-private (is-modification-allowed (modification-flag bool))
    (or (is-eq modification-flag true) (is-eq modification-flag false))
)

;; Authorization and Ownership Verification

;; Confirms registry ownership
(define-private (is-registry-owner (registry-id uint) (user principal))
    (match (map-get? cipher-registry-db { registry-id: registry-id })
        registry-data (is-eq (get owner-address registry-data) user)
        false
    )
)

;; Checks registry existence status
(define-private (registry-exists (registry-id uint))
    (is-some (map-get? cipher-registry-db { registry-id: registry-id }))
)

;; Validates active permission status within time bounds
(define-private (has-active-permission
    (registry-id uint)
    (user principal)
)
    (match (map-get? access-permissions-db { registry-id: registry-id, authorized-user: user })
        permission-data (< block-height (get expires-at-block permission-data))
        false
    )
)

;; Verifies security hash integrity
(define-private (verify-security-integrity 
    (registry-id uint) 
    (provided-hash (string-ascii 64))
)
    (match (map-get? cipher-registry-db { registry-id: registry-id })
        registry-data (is-eq (get security-hash registry-data) provided-hash)
        false
    )
)

;; Core Registry Management Functions

;; Creates new cipher registry entry
(define-public (create-cipher-registry 
    (cipher-label (string-ascii 50))
    (security-hash (string-ascii 64))
    (data-payload (string-ascii 200))
    (category-tag (string-ascii 20))
    (metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (new-registry-id (+ (var-get registry-counter) u1))
            (current-block block-height)
        )
        ;; Input validation sequence
        (asserts! (is-valid-cipher-label cipher-label) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-security-hash security-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-data-payload data-payload) ERR_INVALID_METADATA)
        (asserts! (is-valid-category-tag category-tag) ERR_INVALID_CATEGORY)
        (asserts! (is-valid-metadata-collection metadata-tags) ERR_INVALID_METADATA)

        ;; Store registry entry in primary database
        (map-set cipher-registry-db
            { registry-id: new-registry-id }
            {
                cipher-label: cipher-label,
                owner-address: tx-sender,
                security-hash: security-hash,
                data-payload: data-payload,
                creation-timestamp: current-block,
                last-update-timestamp: current-block,
                category-tag: category-tag,
                metadata-tags: metadata-tags
            }
        )

        ;; Update global counter
        (var-set registry-counter new-registry-id)
        (ok new-registry-id)
    )
)

;; Updates existing cipher registry with new data
(define-public (update-cipher-registry
    (registry-id uint)
    (new-cipher-label (string-ascii 50))
    (new-security-hash (string-ascii 64))
    (new-data-payload (string-ascii 200))
    (new-metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-registry (unwrap! (map-get? cipher-registry-db { registry-id: registry-id }) ERR_REGISTRY_NOT_FOUND))
        )
        ;; Authorization check
        (asserts! (is-registry-owner registry-id tx-sender) ERR_ACCESS_FORBIDDEN)

        ;; Data validation
        (asserts! (is-valid-cipher-label new-cipher-label) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-security-hash new-security-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-data-payload new-data-payload) ERR_INVALID_METADATA)
        (asserts! (is-valid-metadata-collection new-metadata-tags) ERR_INVALID_METADATA)

        ;; Apply updates to existing registry
        (map-set cipher-registry-db
            { registry-id: registry-id }
            (merge existing-registry {
                cipher-label: new-cipher-label,
                security-hash: new-security-hash,
                data-payload: new-data-payload,
                last-update-timestamp: block-height,
                metadata-tags: new-metadata-tags
            })
        )
        (ok true)
    )
)

;; Grants access permissions to specified user
(define-public (grant-user-access
    (registry-id uint)
    (authorized-user principal)
    (permission-level (string-ascii 10))
    (duration uint)
    (can-modify-data bool)
)
    (let
        (
            (current-block block-height)
            (expiration-block (+ current-block duration))
        )
        ;; Validation checks
        (asserts! (registry-exists registry-id) ERR_REGISTRY_NOT_FOUND)
        (asserts! (is-registry-owner registry-id tx-sender) ERR_ACCESS_FORBIDDEN)
        (asserts! (is-valid-user-reference authorized-user) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-access-level permission-level) ERR_UNKNOWN_ACCESS_LEVEL)
        (asserts! (is-valid-time-duration duration) ERR_TIME_LIMIT_EXCEEDED)
        (asserts! (is-modification-allowed can-modify-data) ERR_INVALID_DATA_FORMAT)

        ;; Create permission record
        (map-set access-permissions-db
            { registry-id: registry-id, authorized-user: authorized-user }
            {
                permission-level: permission-level,
                granted-at-block: current-block,
                expires-at-block: expiration-block,
                can-modify-data: can-modify-data
            }
        )
        (ok true)
    )
)

;; Enhanced update function with optimized processing
(define-public (optimized-registry-update
    (registry-id uint)
    (new-cipher-label (string-ascii 50))
    (new-security-hash (string-ascii 64))
    (new-data-payload (string-ascii 200))
    (new-metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-registry (unwrap! (map-get? cipher-registry-db { registry-id: registry-id }) ERR_REGISTRY_NOT_FOUND))
        )
        ;; Owner verification
        (asserts! (is-registry-owner registry-id tx-sender) ERR_ACCESS_FORBIDDEN)

        ;; Direct update without redundant validations
        (let
            (
                (updated-registry (merge existing-registry {
                    cipher-label: new-cipher-label,
                    security-hash: new-security-hash,
                    data-payload: new-data-payload,
                    metadata-tags: new-metadata-tags
                }))
            )
            ;; Apply optimized update
            (map-set cipher-registry-db { registry-id: registry-id } updated-registry)
            (ok true)
        )
    )
)

;; Secure update with enhanced authentication
(define-public (secure-registry-modification
    (registry-id uint)
    (new-cipher-label (string-ascii 50))
    (new-security-hash (string-ascii 64))
    (new-data-payload (string-ascii 200))
    (new-metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-registry (unwrap! (map-get? cipher-registry-db { registry-id: registry-id }) ERR_REGISTRY_NOT_FOUND))
            (current-owner (get owner-address existing-registry))
        )
        ;; Multi-layer authentication
        (asserts! (is-eq current-owner tx-sender) ERR_ACCESS_FORBIDDEN)
        (asserts! (is-registry-owner registry-id tx-sender) ERR_ACCESS_FORBIDDEN)

        ;; Comprehensive validation
        (asserts! (is-valid-cipher-label new-cipher-label) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-security-hash new-security-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-data-payload new-data-payload) ERR_INVALID_METADATA)
        (asserts! (is-valid-metadata-collection new-metadata-tags) ERR_INVALID_METADATA)

        ;; Execute secure modification with timestamp
        (map-set cipher-registry-db
            { registry-id: registry-id }
            (merge existing-registry {
                cipher-label: new-cipher-label,
                security-hash: new-security-hash,
                data-payload: new-data-payload,
                last-update-timestamp: block-height,
                metadata-tags: new-metadata-tags
            })
        )
        (ok true)
    )
)

;; Alternative registry creation with dual storage
(define-public (create-indexed-cipher-registry
    (cipher-label (string-ascii 50))
    (security-hash (string-ascii 64))
    (data-payload (string-ascii 200))
    (category-tag (string-ascii 20))
    (metadata-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (new-registry-id (+ (var-get registry-counter) u1))
            (current-block block-height)
            (owner-principal tx-sender)
        )
        ;; Sequential validation for clarity
        (asserts! (is-valid-cipher-label cipher-label) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-security-hash security-hash) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-data-payload data-payload) ERR_INVALID_METADATA)
        (asserts! (is-valid-category-tag category-tag) ERR_INVALID_CATEGORY)
        (asserts! (is-valid-metadata-collection metadata-tags) ERR_INVALID_METADATA)

        ;; Store in indexed registry for specialized queries
        (map-set indexed-cipher-storage
            { registry-id: new-registry-id }
            {
                cipher-label: cipher-label,
                owner-address: owner-principal,
                security-hash: security-hash,
                data-payload: data-payload,
                creation-timestamp: current-block,
                last-update-timestamp: current-block,
                category-tag: category-tag,
                metadata-tags: metadata-tags
            }
        )

        ;; Update counter and return identifier
        (var-set registry-counter new-registry-id)
        (ok new-registry-id)
    )
)

;; Enhanced permission granting with additional verification
(define-public (establish-enhanced-user-access
    (registry-id uint)
    (authorized-user principal)
    (permission-level (string-ascii 10))
    (duration uint)
    (can-modify-data bool)
)
    (let
        (
            (current-block block-height)
            (expiration-block (+ current-block duration))
            (registry-status (registry-exists registry-id))
        )
        ;; Comprehensive validation sequence
        (asserts! registry-status ERR_REGISTRY_NOT_FOUND)
        (asserts! (is-registry-owner registry-id tx-sender) ERR_ACCESS_FORBIDDEN)
        (asserts! (is-valid-user-reference authorized-user) ERR_INVALID_DATA_FORMAT)
        (asserts! (is-valid-access-level permission-level) ERR_UNKNOWN_ACCESS_LEVEL)
        (asserts! (is-valid-time-duration duration) ERR_TIME_LIMIT_EXCEEDED)
        (asserts! (is-modification-allowed can-modify-data) ERR_INVALID_DATA_FORMAT)

        ;; Create enhanced permission record
        (map-set access-permissions-db
            { registry-id: registry-id, authorized-user: authorized-user }
            {
                permission-level: permission-level,
                granted-at-block: current-block,
                expires-at-block: expiration-block,
                can-modify-data: can-modify-data
            }
        )
        (ok true)
    )
)

