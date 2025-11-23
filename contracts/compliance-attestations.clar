(define-map attestations
    {
        issuer: principal,
        subject: principal,
        t: uint,
    }
    {
        ref: (string-utf8 256),
        expires-at: uint,
        revoked: bool,
    }
)

(define-constant ERR-NOT-FOUND u404)

(define-public (issue
        (subject principal)
        (t uint)
        (ref (string-utf8 256))
        (expires-at uint)
    )
    (let (
            (key {
                issuer: tx-sender,
                subject: subject,
                t: t,
            })
            (val {
                ref: ref,
                expires-at: expires-at,
                revoked: false,
            })
        )
        (map-set attestations key val)
        (ok true)
    )
)

(define-public (revoke
        (subject principal)
        (t uint)
    )
    (let ((key {
            issuer: tx-sender,
            subject: subject,
            t: t,
        }))
        (match (map-get? attestations key)
            existing (let ((val {
                    ref: (get ref existing),
                    expires-at: (get expires-at existing),
                    revoked: true,
                }))
                (map-set attestations key val)
                (ok true)
            )
            (err ERR-NOT-FOUND)
        )
    )
)

(define-read-only (get-attestation
        (issuer principal)
        (subject principal)
        (t uint)
    )
    (map-get? attestations {
        issuer: issuer,
        subject: subject,
        t: t,
    })
)

(define-read-only (is-valid
        (issuer principal)
        (subject principal)
        (t uint)
    )
    (match (map-get? attestations {
        issuer: issuer,
        subject: subject,
        t: t,
    })
        v (let ((expires-at (get expires-at v)))
            (and
                (not (get revoked v))
                (or (is-eq expires-at u0) (> expires-at burn-block-height))
            )
        )
        false
    )
)
