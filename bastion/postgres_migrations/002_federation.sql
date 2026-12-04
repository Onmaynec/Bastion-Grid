-- Federated identities, signed policy activation and session assurance.
ALTER TABLE bastion.identities ADD COLUMN auth_method text NOT NULL DEFAULT 'lab'
    CHECK (auth_method IN ('lab','oidc'));
ALTER TABLE bastion.identities ADD COLUMN oidc_issuer text;
ALTER TABLE bastion.identities ADD COLUMN oidc_sub text;
CREATE UNIQUE INDEX identities_oidc_subject ON bastion.identities(tenant,oidc_issuer,oidc_sub);
ALTER TABLE bastion.sessions ADD COLUMN auth_method text NOT NULL DEFAULT 'lab'
    CHECK (auth_method IN ('lab','oidc'));
ALTER TABLE bastion.sessions ADD COLUMN acr text;
ALTER TABLE bastion.sessions ADD COLUMN auth_time double precision;
ALTER TABLE bastion.sessions ADD COLUMN idle_seconds integer;
ALTER TABLE bastion.sessions ADD COLUMN policy_digest text;
CREATE TABLE bastion.federated_policy (
    tenant text PRIMARY KEY, issuer text NOT NULL, client_id text NOT NULL,
    revision bigint NOT NULL, digest text NOT NULL, expires double precision NOT NULL
);
ALTER TABLE bastion.federated_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE bastion.federated_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON bastion.federated_policy TO bastion_runtime
    USING (tenant=bastion.bound_tenant()) WITH CHECK (tenant=bastion.bound_tenant());
GRANT SELECT,INSERT,UPDATE ON bastion.federated_policy TO bastion_runtime;
