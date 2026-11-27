-- The oracle's signed prices are attestations (they were statements).
ALTER TABLE statements RENAME TO attestations;
ALTER TABLE rejected RENAME COLUMN statement TO attestation;
