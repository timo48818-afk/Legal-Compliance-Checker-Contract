(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_STATUS (err u103))
(define-constant ERR_EXPIRED (err u104))
(define-constant ERR_INVALID_ENTITY (err u105))
(define-constant ERR_INVALID_SCORE (err u106))
(define-constant BASE_SCORE u100)
(define-constant MAX_SCORE u1000)
(define-constant MIN_SCORE u0)

(define-data-var contract-admin principal CONTRACT_OWNER)
(define-data-var requirement-counter uint u0)
(define-data-var audit-counter uint u0)

(define-map compliance-requirements
    uint
    {
        name: (string-ascii 100),
        description: (string-ascii 500),
        category: (string-ascii 50),
        created-at: uint,
        expires-at: uint,
        is-active: bool,
        created-by: principal,
    }
)

(define-map entity-compliance
    {
        entity: principal,
        requirement-id: uint,
    }
    {
        status: (string-ascii 20),
        verified-at: uint,
        verified-by: principal,
        evidence-hash: (string-ascii 64),
        expires-at: uint,
        notes: (string-ascii 300),
    }
)

(define-map compliance-audits
    uint
    {
        entity: principal,
        requirement-id: uint,
        auditor: principal,
        status: (string-ascii 20),
        findings: (string-ascii 500),
        conducted-at: uint,
        due-date: uint,
    }
)

(define-map authorized-auditors
    principal
    bool
)

(define-map entity-profiles
    principal
    {
        name: (string-ascii 100),
        entity-type: (string-ascii 50),
        registered-at: uint,
        is-active: bool,
    }
)

(define-map compliance-history
    {
        entity: principal,
        requirement-id: uint,
        timestamp: uint,
    }
    {
        previous-status: (string-ascii 20),
        new-status: (string-ascii 20),
        changed-by: principal,
        reason: (string-ascii 300),
    }
)

(define-map entity-scores
    principal
    {
        current-score: uint,
        total-requirements: uint,
        compliant-count: uint,
        non-compliant-count: uint,
        pending-count: uint,
        on-time-submissions: uint,
        late-submissions: uint,
        revocations: uint,
        last-updated: uint,
        score-tier: (string-ascii 20),
    }
)

(define-map scoring-parameters
    (string-ascii 50)
    uint
)

(define-map entity-compliance-thresholds
    principal
    {
        threshold-score: uint,
        is-active: bool,
        set-at: uint,
        set-by: principal,
    }
)

(define-map escalation-events
    {
        entity: principal,
        escalation-id: uint,
    }
    {
        triggered-at: uint,
        previous-score: uint,
        current-score: uint,
        threshold-breached: uint,
        escalation-level: (string-ascii 20),
        status: (string-ascii 20),
    }
)

(define-data-var escalation-counter uint u0)

(define-read-only (get-contract-admin)
    (var-get contract-admin)
)

(define-read-only (is-authorized-auditor (auditor principal))
    (default-to false (map-get? authorized-auditors auditor))
)

(define-read-only (get-compliance-requirement (requirement-id uint))
    (map-get? compliance-requirements requirement-id)
)

(define-read-only (get-entity-compliance
        (entity principal)
        (requirement-id uint)
    )
    (map-get? entity-compliance {
        entity: entity,
        requirement-id: requirement-id,
    })
)

(define-read-only (get-compliance-audit (audit-id uint))
    (map-get? compliance-audits audit-id)
)

(define-read-only (get-entity-profile (entity principal))
    (map-get? entity-profiles entity)
)

(define-read-only (get-compliance-history
        (entity principal)
        (requirement-id uint)
        (timestamp uint)
    )
    (map-get? compliance-history {
        entity: entity,
        requirement-id: requirement-id,
        timestamp: timestamp,
    })
)

(define-read-only (is-compliance-current
        (entity principal)
        (requirement-id uint)
    )
    (match (get-entity-compliance entity requirement-id)
        compliance-record (let ((current-block burn-block-height))
            (and
                (is-eq (get status compliance-record) "compliant")
                (> (get expires-at compliance-record) current-block)
            )
        )
        false
    )
)

(define-read-only (check-compliance-status
        (entity principal)
        (requirement-id uint)
    )
    (match (get-entity-compliance entity requirement-id)
        compliance-record (let (
                (current-block burn-block-height)
                (status (get status compliance-record))
                (expires-at (get expires-at compliance-record))
            )
            {
                status: status,
                is-current: (and (is-eq status "compliant") (> expires-at current-block)),
                expires-at: expires-at,
                blocks-until-expiry: (if (> expires-at current-block)
                    (- expires-at current-block)
                    u0
                ),
                verified-by: (get verified-by compliance-record),
                last-updated: (get verified-at compliance-record),
            }
        )
        {
            status: "not-set",
            is-current: false,
            expires-at: u0,
            blocks-until-expiry: u0,
            verified-by: tx-sender,
            last-updated: u0,
        }
    )
)

(define-public (set-contract-admin (new-admin principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (var-set contract-admin new-admin)
        (ok true)
    )
)

(define-public (add-authorized-auditor (auditor principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (map-set authorized-auditors auditor true)
        (ok true)
    )
)

(define-public (remove-authorized-auditor (auditor principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (map-delete authorized-auditors auditor)
        (ok true)
    )
)

(define-public (register-entity
        (name (string-ascii 100))
        (entity-type (string-ascii 50))
    )
    (let ((current-block burn-block-height))
        (asserts! (is-none (get-entity-profile tx-sender)) ERR_ALREADY_EXISTS)
        (map-set entity-profiles tx-sender {
            name: name,
            entity-type: entity-type,
            registered-at: current-block,
            is-active: true,
        })
        (ok true)
    )
)

(define-public (create-compliance-requirement
        (name (string-ascii 100))
        (description (string-ascii 500))
        (category (string-ascii 50))
        (expires-at uint)
    )
    (let (
            (requirement-id (+ (var-get requirement-counter) u1))
            (current-block burn-block-height)
        )
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (> expires-at current-block) ERR_INVALID_STATUS)
        (map-set compliance-requirements requirement-id {
            name: name,
            description: description,
            category: category,
            created-at: current-block,
            expires-at: expires-at,
            is-active: true,
            created-by: tx-sender,
        })
        (var-set requirement-counter requirement-id)
        (ok requirement-id)
    )
)

(define-public (submit-compliance-evidence
        (requirement-id uint)
        (evidence-hash (string-ascii 64))
        (evidence-description (string-ascii 300))
    )
    (let ((current-block burn-block-height))
        (asserts! (is-some (get-entity-profile tx-sender)) ERR_INVALID_ENTITY)
        (asserts! (is-some (get-compliance-requirement requirement-id))
            ERR_NOT_FOUND
        )

        (map-set entity-compliance {
            entity: tx-sender,
            requirement-id: requirement-id,
        } {
            status: "pending-review",
            verified-at: current-block,
            verified-by: tx-sender,
            evidence-hash: evidence-hash,
            expires-at: (+ current-block u5000),
            notes: evidence-description,
        })
        (update-entity-score-data tx-sender "pending-review")
        (ok true)
    )
)

(define-public (approve-compliance
        (entity principal)
        (requirement-id uint)
        (validity-period uint)
    )
    (let ((current-block burn-block-height))
        (asserts!
            (or
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )

        (asserts! (is-some (get-entity-compliance entity requirement-id))
            ERR_NOT_FOUND
        )

        (map-set compliance-history {
            entity: entity,
            requirement-id: requirement-id,
            timestamp: current-block,
        } {
            previous-status: "pending-review",
            new-status: "compliant",
            changed-by: tx-sender,
            reason: "Approved by auditor",
        })

        (map-set entity-compliance {
            entity: entity,
            requirement-id: requirement-id,
        } {
            status: "compliant",
            verified-at: current-block,
            verified-by: tx-sender,
            evidence-hash: "",
            expires-at: (+ current-block validity-period),
            notes: "Compliance approved",
        })
        (update-entity-score-data entity "compliant")
        (ok true)
    )
)

(define-public (reject-compliance
        (entity principal)
        (requirement-id uint)
        (reason (string-ascii 300))
    )
    (let ((current-block burn-block-height))
        (asserts!
            (or
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )

        (asserts! (is-some (get-entity-compliance entity requirement-id))
            ERR_NOT_FOUND
        )

        (map-set compliance-history {
            entity: entity,
            requirement-id: requirement-id,
            timestamp: current-block,
        } {
            previous-status: "pending-review",
            new-status: "non-compliant",
            changed-by: tx-sender,
            reason: reason,
        })

        (map-set entity-compliance {
            entity: entity,
            requirement-id: requirement-id,
        } {
            status: "non-compliant",
            verified-at: current-block,
            verified-by: tx-sender,
            evidence-hash: "",
            expires-at: u0,
            notes: reason,
        })
        (update-entity-score-data entity "non-compliant")
        (ok true)
    )
)

(define-public (conduct-audit
        (entity principal)
        (requirement-id uint)
        (findings (string-ascii 500))
        (status (string-ascii 20))
        (due-date uint)
    )
    (let (
            (audit-id (+ (var-get audit-counter) u1))
            (current-block burn-block-height)
        )
        (asserts! (is-authorized-auditor tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-some (get-compliance-requirement requirement-id))
            ERR_NOT_FOUND
        )
        (asserts! (> due-date current-block) ERR_INVALID_STATUS)

        (map-set compliance-audits audit-id {
            entity: entity,
            requirement-id: requirement-id,
            auditor: tx-sender,
            status: status,
            findings: findings,
            conducted-at: current-block,
            due-date: due-date,
        })
        (var-set audit-counter audit-id)
        (ok audit-id)
    )
)

(define-public (extend-compliance-deadline
        (entity principal)
        (requirement-id uint)
        (new-expires-at uint)
    )
    (let ((current-block burn-block-height))
        (asserts!
            (or
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )
        (asserts! (> new-expires-at current-block) ERR_INVALID_STATUS)
        (asserts! (is-some (get-entity-compliance entity requirement-id))
            ERR_NOT_FOUND
        )

        (map-set compliance-history {
            entity: entity,
            requirement-id: requirement-id,
            timestamp: current-block,
        } {
            previous-status: "compliant",
            new-status: "compliant",
            changed-by: tx-sender,
            reason: "Deadline extended",
        })

        (ok (unwrap! (update-compliance-expires entity requirement-id new-expires-at)
            ERR_NOT_FOUND
        ))
    )
)

(define-private (update-compliance-expires
        (entity principal)
        (requirement-id uint)
        (new-expires-at uint)
    )
    (match (get-entity-compliance entity requirement-id)
        existing-record (begin
            (map-set entity-compliance {
                entity: entity,
                requirement-id: requirement-id,
            }
                (merge existing-record { expires-at: new-expires-at })
            )
            (ok true)
        )
        (err ERR_NOT_FOUND)
    )
)

(define-public (emergency-compliance-override
        (entity principal)
        (requirement-id uint)
        (override-reason (string-ascii 300))
    )
    (let ((current-block burn-block-height))
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)

        (map-set entity-compliance {
            entity: entity,
            requirement-id: requirement-id,
        } {
            status: "emergency-override",
            verified-at: current-block,
            verified-by: tx-sender,
            evidence-hash: "emergency-override",
            expires-at: (+ current-block u10000),
            notes: override-reason,
        })

        (map-set compliance-history {
            entity: entity,
            requirement-id: requirement-id,
            timestamp: current-block,
        } {
            previous-status: "unknown",
            new-status: "emergency-override",
            changed-by: tx-sender,
            reason: override-reason,
        })
        (ok true)
    )
)

(define-public (revoke-compliance
        (entity principal)
        (requirement-id uint)
        (revocation-reason (string-ascii 300))
    )
    (let ((current-block burn-block-height))
        (asserts!
            (or
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )
        (asserts! (is-some (get-entity-compliance entity requirement-id))
            ERR_NOT_FOUND
        )

        (map-set compliance-history {
            entity: entity,
            requirement-id: requirement-id,
            timestamp: current-block,
        } {
            previous-status: "compliant",
            new-status: "revoked",
            changed-by: tx-sender,
            reason: revocation-reason,
        })

        (map-set entity-compliance {
            entity: entity,
            requirement-id: requirement-id,
        } {
            status: "revoked",
            verified-at: current-block,
            verified-by: tx-sender,
            evidence-hash: "",
            expires-at: u0,
            notes: revocation-reason,
        })
        (update-entity-score-data entity "revoked")
        (ok true)
    )
)

(define-public (bulk-approve-compliance
        (entities (list 10 principal))
        (requirement-id uint)
        (validity-period uint)
    )
    (let ((current-block burn-block-height))
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (is-some (get-compliance-requirement requirement-id))
            ERR_NOT_FOUND
        )

        (fold approve-entity-compliance entities (ok u0))
    )
)

(define-private (approve-entity-compliance
        (entity principal)
        (previous-result (response uint uint))
    )
    (match previous-result
        success-count (let ((current-block burn-block-height))
            (map-set entity-compliance {
                entity: entity,
                requirement-id: u1,
            } {
                status: "compliant",
                verified-at: current-block,
                verified-by: tx-sender,
                evidence-hash: "bulk-approved",
                expires-at: (+ current-block u5000),
                notes: "Bulk compliance approval",
            })
            (ok (+ success-count u1))
        )
        error-val (err error-val)
    )
)

(define-read-only (get-compliance-summary (entity principal))
    (let ((entity-profile (get-entity-profile entity)))
        (match entity-profile
            profile
            {
                entity: entity,
                name: (get name profile),
                entity-type: (get entity-type profile),
                is-active: (get is-active profile),
                registered-at: (get registered-at profile),
            }
            {
                entity: entity,
                name: "Unknown",
                entity-type: "Unknown",
                is-active: false,
                registered-at: u0,
            }
        )
    )
)

(define-read-only (generate-compliance-report (entity principal))
    (let (
            (entity-profile (get-entity-profile entity))
            (current-block burn-block-height)
        )
        (match entity-profile
            profile
            {
                entity: entity,
                entity-name: (get name profile),
                entity-type: (get entity-type profile),
                report-generated-at: current-block,
                is-active: (get is-active profile),
                registered-at: (get registered-at profile),
            }
            {
                entity: entity,
                entity-name: "Unknown Entity",
                entity-type: "Unknown",
                report-generated-at: current-block,
                is-active: false,
                registered-at: u0,
            }
        )
    )
)

(define-read-only (get-all-requirements)
    (let ((max-id (var-get requirement-counter)))
        (map get-requirement-by-id (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10))
    )
)

(define-private (get-requirement-by-id (id uint))
    (match (get-compliance-requirement id)
        requirement
        {
            id: id,
            name: (get name requirement),
            description: (get description requirement),
            category: (get category requirement),
            is-active: (get is-active requirement),
            created-at: (get created-at requirement),
            expires-at: (get expires-at requirement),
        }
        {
            id: id,
            name: "",
            description: "",
            category: "",
            is-active: false,
            created-at: u0,
            expires-at: u0,
        }
    )
)

(define-read-only (get-entity-compliance-list (entity principal))
    (let ((requirement-ids (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10)))
        (filter is-valid-compliance (map get-compliance-record requirement-ids))
    )
)

(define-private (get-compliance-record (requirement-id uint))
    (match (get-entity-compliance tx-sender requirement-id)
        record
        {
            requirement-id: requirement-id,
            status: (get status record),
            verified-at: (get verified-at record),
            expires-at: (get expires-at record),
            is-valid: true,
        }
        {
            requirement-id: requirement-id,
            status: "",
            verified-at: u0,
            expires-at: u0,
            is-valid: false,
        }
    )
)

(define-private (is-valid-compliance (record {
    requirement-id: uint,
    status: (string-ascii 20),
    verified-at: uint,
    expires-at: uint,
    is-valid: bool,
}))
    (get is-valid record)
)

(define-read-only (get-expiring-compliance
        (entity principal)
        (blocks-ahead uint)
    )
    (let (
            (current-block burn-block-height)
            (expiry-threshold (+ current-block blocks-ahead))
        )
        (filter is-expiring-soon (get-entity-compliance-list entity))
    )
)

(define-private (is-expiring-soon (record {
    requirement-id: uint,
    status: (string-ascii 20),
    verified-at: uint,
    expires-at: uint,
    is-valid: bool,
}))
    (let ((current-block burn-block-height))
        (and
            (get is-valid record)
            (> (get expires-at record) current-block)
            (< (get expires-at record) (+ current-block u1000))
        )
    )
)

(define-read-only (get-audit-trail
        (entity principal)
        (requirement-id uint)
    )
    (let ((timestamps (list u1 u2 u3 u4 u5)))
        (filter is-valid-history-entry
            (map get-history-entry-for-entity timestamps)
        )
    )
)

(define-private (get-history-entry-for-entity (timestamp uint))
    (match (get-compliance-history tx-sender u1 timestamp)
        history
        {
            timestamp: timestamp,
            previous-status: (get previous-status history),
            new-status: (get new-status history),
            changed-by: (get changed-by history),
            reason: (get reason history),
            is-valid: true,
        }
        {
            timestamp: timestamp,
            previous-status: "",
            new-status: "",
            changed-by: CONTRACT_OWNER,
            reason: "",
            is-valid: false,
        }
    )
)

(define-private (is-valid-history-entry (entry {
    timestamp: uint,
    previous-status: (string-ascii 20),
    new-status: (string-ascii 20),
    changed-by: principal,
    reason: (string-ascii 300),
    is-valid: bool,
}))
    (get is-valid entry)
)

(define-public (update-entity-profile
        (entity principal)
        (name (string-ascii 100))
        (entity-type (string-ascii 50))
    )
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (is-some (get-entity-profile entity)) ERR_NOT_FOUND)

        (map-set entity-profiles entity {
            name: name,
            entity-type: entity-type,
            registered-at: (get registered-at
                (unwrap! (get-entity-profile entity) ERR_NOT_FOUND)
            ),
            is-active: true,
        })
        (ok true)
    )
)

(define-public (deactivate-entity (entity principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (is-some (get-entity-profile entity)) ERR_NOT_FOUND)

        (let ((profile (unwrap! (get-entity-profile entity) ERR_NOT_FOUND)))
            (map-set entity-profiles entity (merge profile { is-active: false }))
            (ok true)
        )
    )
)

(define-public (deactivate-requirement (requirement-id uint))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (is-some (get-compliance-requirement requirement-id))
            ERR_NOT_FOUND
        )

        (let ((requirement (unwrap! (get-compliance-requirement requirement-id) ERR_NOT_FOUND)))
            (map-set compliance-requirements requirement-id
                (merge requirement { is-active: false })
            )
            (ok true)
        )
    )
)

(define-private (calculate-compliance-score (entity principal))
    (let ((score-data (default-to {
            current-score: BASE_SCORE,
            total-requirements: u0,
            compliant-count: u0,
            non-compliant-count: u0,
            pending-count: u0,
            on-time-submissions: u0,
            late-submissions: u0,
            revocations: u0,
            last-updated: u0,
            score-tier: "unrated",
        }
            (map-get? entity-scores entity)
        )))
        (let (
                (total (get total-requirements score-data))
                (compliant (get compliant-count score-data))
                (non-compliant (get non-compliant-count score-data))
                (revocations (get revocations score-data))
                (on-time (get on-time-submissions score-data))
                (late (get late-submissions score-data))
                (base-score BASE_SCORE)
            )
            (if (is-eq total u0)
                base-score
                (let (
                        (compliance-ratio (/ (* compliant u100) total))
                        (penalty-score (* non-compliant u20))
                        (revocation-penalty (* revocations u50))
                        (timeliness-bonus (if (> (+ on-time late) u0)
                            (/ (* on-time u30) (+ on-time late))
                            u0
                        ))
                        (calculated-score (+ base-score (/ (* compliance-ratio u6) u1)
                            timeliness-bonus
                        ))
                    )
                    (let ((final-score (- calculated-score (+ penalty-score revocation-penalty))))
                        (if (> final-score MAX_SCORE)
                            MAX_SCORE
                            (if (< final-score MIN_SCORE)
                                MIN_SCORE
                                final-score
                            )
                        )
                    )
                )
            )
        )
    )
)

(define-private (get-score-tier (score uint))
    (if (>= score u800)
        "excellent"
        (if (>= score u600)
            "good"
            (if (>= score u400)
                "fair"
                (if (>= score u200)
                    "poor"
                    "critical"
                )
            )
        )
    )
)

(define-private (update-entity-score-data
        (entity principal)
        (status (string-ascii 20))
    )
    (let (
            (current-data (default-to {
                current-score: BASE_SCORE,
                total-requirements: u0,
                compliant-count: u0,
                non-compliant-count: u0,
                pending-count: u0,
                on-time-submissions: u0,
                late-submissions: u0,
                revocations: u0,
                last-updated: u0,
                score-tier: "unrated",
            }
                (map-get? entity-scores entity)
            ))
            (current-block burn-block-height)
        )
        (let (
                (updated-data (merge current-data {
                    total-requirements: (+ (get total-requirements current-data) u1),
                    compliant-count: (if (is-eq status "compliant")
                        (+ (get compliant-count current-data) u1)
                        (get compliant-count current-data)
                    ),
                    non-compliant-count: (if (is-eq status "non-compliant")
                        (+ (get non-compliant-count current-data) u1)
                        (get non-compliant-count current-data)
                    ),
                    pending-count: (if (is-eq status "pending-review")
                        (+ (get pending-count current-data) u1)
                        (get pending-count current-data)
                    ),
                    revocations: (if (is-eq status "revoked")
                        (+ (get revocations current-data) u1)
                        (get revocations current-data)
                    ),
                    last-updated: current-block,
                }))
                (new-score (calculate-compliance-score entity))
            )
            (map-set entity-scores entity
                (merge updated-data {
                    current-score: new-score,
                    score-tier: (get-score-tier new-score),
                })
            )
        )
    )
)

(define-public (initialize-scoring-parameters)
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (map-set scoring-parameters "base-score" BASE_SCORE)
        (map-set scoring-parameters "max-score" MAX_SCORE)
        (map-set scoring-parameters "compliance-weight" u600)
        (map-set scoring-parameters "timeliness-weight" u300)
        (map-set scoring-parameters "penalty-weight" u200)
        (ok true)
    )
)

(define-public (calculate-entity-score (entity principal))
    (begin
        (asserts!
            (or
                (is-eq tx-sender entity)
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )
        (asserts! (is-some (get-entity-profile entity)) ERR_INVALID_ENTITY)

        (let ((calculated-score (calculate-compliance-score entity)))
            (update-entity-score-data entity "calculated")
            (ok calculated-score)
        )
    )
)

(define-public (update-score-on-status-change
        (entity principal)
        (status (string-ascii 20))
    )
    (begin
        (asserts!
            (or
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )
        (update-entity-score-data entity status)
        (ok true)
    )
)

(define-read-only (get-entity-score (entity principal))
    (map-get? entity-scores entity)
)

(define-read-only (get-entity-score-summary (entity principal))
    (match (get-entity-score entity)
        score-data
        {
            entity: entity,
            current-score: (get current-score score-data),
            score-tier: (get score-tier score-data),
            total-requirements: (get total-requirements score-data),
            compliance-rate: (if (> (get total-requirements score-data) u0)
                (/ (* (get compliant-count score-data) u100)
                    (get total-requirements score-data)
                )
                u0
            ),
            last-updated: (get last-updated score-data),
        }
        {
            entity: entity,
            current-score: BASE_SCORE,
            score-tier: "unrated",
            total-requirements: u0,
            compliance-rate: u0,
            last-updated: u0,
        }
    )
)

(define-read-only (get-score-breakdown (entity principal))
    (match (get-entity-score entity)
        score-data
        {
            entity: entity,
            compliant-count: (get compliant-count score-data),
            non-compliant-count: (get non-compliant-count score-data),
            pending-count: (get pending-count score-data),
            revocations: (get revocations score-data),
            on-time-submissions: (get on-time-submissions score-data),
            late-submissions: (get late-submissions score-data),
            total-requirements: (get total-requirements score-data),
        }
        {
            entity: entity,
            compliant-count: u0,
            non-compliant-count: u0,
            pending-count: u0,
            revocations: u0,
            on-time-submissions: u0,
            late-submissions: u0,
            total-requirements: u0,
        }
    )
)

(define-read-only (get-scoring-parameters)
    {
        base-score: (default-to BASE_SCORE (map-get? scoring-parameters "base-score")),
        max-score: (default-to MAX_SCORE (map-get? scoring-parameters "max-score")),
        compliance-weight: (default-to u600 (map-get? scoring-parameters "compliance-weight")),
        timeliness-weight: (default-to u300 (map-get? scoring-parameters "timeliness-weight")),
        penalty-weight: (default-to u200 (map-get? scoring-parameters "penalty-weight")),
    }
)

(define-read-only (compare-entity-scores
        (entity1 principal)
        (entity2 principal)
    )
    (let (
            (score1 (get current-score
                (default-to {
                    current-score: BASE_SCORE,
                    total-requirements: u0,
                    compliant-count: u0,
                    non-compliant-count: u0,
                    pending-count: u0,
                    on-time-submissions: u0,
                    late-submissions: u0,
                    revocations: u0,
                    last-updated: u0,
                    score-tier: "unrated",
                }
                    (get-entity-score entity1)
                )))
            (score2 (get current-score
                (default-to {
                    current-score: BASE_SCORE,
                    total-requirements: u0,
                    compliant-count: u0,
                    non-compliant-count: u0,
                    pending-count: u0,
                    on-time-submissions: u0,
                    late-submissions: u0,
                    revocations: u0,
                    last-updated: u0,
                    score-tier: "unrated",
                }
                    (get-entity-score entity2)
                )))
        )
        {
            entity1: entity1,
            entity1-score: score1,
            entity2: entity2,
            entity2-score: score2,
            comparison: (if (> score1 score2)
                "entity1-higher"
                (if (> score2 score1)
                    "entity2-higher"
                    "equal"
                )
            ),
        }
    )
)

(define-read-only (get-entities-by-score-tier (tier (string-ascii 20)))
    {
        tier: tier,
        description: (if (is-eq tier "excellent")
            "Score 800-1000: Outstanding compliance"
            (if (is-eq tier "good")
                "Score 600-799: Good compliance"
                (if (is-eq tier "fair")
                    "Score 400-599: Fair compliance"
                    (if (is-eq tier "poor")
                        "Score 200-399: Poor compliance"
                        "Score 0-199: Critical compliance issues"
                    )
                )
            )
        ),
    }
)

(define-public (set-compliance-threshold
        (entity principal)
        (threshold-score uint)
    )
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (<= threshold-score MAX_SCORE) ERR_INVALID_SCORE)
        (map-set entity-compliance-thresholds entity {
            threshold-score: threshold-score,
            is-active: true,
            set-at: burn-block-height,
            set-by: tx-sender,
        })
        (ok true)
    )
)

(define-public (disable-compliance-threshold (entity principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract-admin)) ERR_UNAUTHORIZED)
        (asserts! (is-some (map-get? entity-compliance-thresholds entity))
            ERR_NOT_FOUND
        )
        (let ((threshold (unwrap! (map-get? entity-compliance-thresholds entity) ERR_NOT_FOUND)))
            (map-set entity-compliance-thresholds entity
                (merge threshold { is-active: false })
            )
            (ok true)
        )
    )
)

(define-read-only (get-compliance-threshold (entity principal))
    (map-get? entity-compliance-thresholds entity)
)

(define-read-only (get-escalation-event
        (entity principal)
        (escalation-id uint)
    )
    (map-get? escalation-events {
        entity: entity,
        escalation-id: escalation-id,
    })
)

(define-private (get-escalation-level (score-drop uint))
    (if (>= score-drop u300)
        "critical"
        (if (>= score-drop u200)
            "high"
            (if (>= score-drop u100)
                "medium"
                "low"
            )
        )
    )
)

(define-public (evaluate-and-escalate (entity principal))
    (let (
            (current-block burn-block-height)
            (entity-score-data (map-get? entity-scores entity))
            (threshold-data (map-get? entity-compliance-thresholds entity))
        )
        (asserts!
            (or
                (is-eq tx-sender (var-get contract-admin))
                (is-authorized-auditor tx-sender)
            )
            ERR_UNAUTHORIZED
        )
        (asserts! (is-some entity-score-data) ERR_INVALID_ENTITY)
        (match threshold-data
            threshold (let (
                    (current-score (get current-score
                        (unwrap! entity-score-data ERR_INVALID_ENTITY)
                    ))
                    (threshold-score (get threshold-score threshold))
                    (is-threshold-active (get is-active threshold))
                )
                (if (and is-threshold-active (< current-score threshold-score))
                    (let (
                            (score-drop (- threshold-score current-score))
                            (escalation-id (+ (var-get escalation-counter) u1))
                            (escalation-level (get-escalation-level score-drop))
                            (previous-score threshold-score)
                        )
                        (map-set escalation-events {
                            entity: entity,
                            escalation-id: escalation-id,
                        } {
                            triggered-at: current-block,
                            previous-score: previous-score,
                            current-score: current-score,
                            threshold-breached: score-drop,
                            escalation-level: escalation-level,
                            status: "escalated",
                        })
                        (var-set escalation-counter escalation-id)
                        (ok {
                            escalation-triggered: true,
                            escalation-id: escalation-id,
                            escalation-level: escalation-level,
                            score-drop: score-drop,
                        })
                    )
                    (ok {
                        escalation-triggered: false,
                        escalation-id: u0,
                        escalation-level: "none",
                        score-drop: u0,
                    })
                )
            )
            (ok {
                escalation-triggered: false,
                escalation-id: u0,
                escalation-level: "none",
                score-drop: u0,
            })
        )
    )
)

(define-read-only (is-below-threshold (entity principal))
    (match (map-get? entity-scores entity)
        entity-score-data (match (map-get? entity-compliance-thresholds entity)
            threshold (and
                (get is-active threshold)
                (< (get current-score entity-score-data)
                    (get threshold-score threshold)
                )
            )
            false
        )
        false
    )
)
