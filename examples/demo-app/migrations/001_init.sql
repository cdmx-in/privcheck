-- Fictional demo migration: deliberately collects PII.
CREATE TABLE customers (
    id SERIAL PRIMARY KEY,
    pan_number VARCHAR(10),
    company VARCHAR(120),
    created_at TIMESTAMP DEFAULT now()
);

ALTER TABLE customers ADD COLUMN date_of_birth DATE;
