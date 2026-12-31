# **AALAI — Phase 1: Platform Foundation**

**Objective:** Establish the reusable, secure and centralized platform foundation required for every AALAI agent, business and application.

Phase 1 should be implemented independently of specific business applications such as Queue Management, Self-Checkout and Appointment Booking.

**12** core implementation modules · **3** primary user groups

## **1. Core Modules**

| ID    | Module                 | Primary responsibility                    |
| ----- | ---------------------- | ----------------------------------------- |
| PF-01 | AALAI Identity         | Universal digital identity                |
| PF-02 | Authentication         | Secure access and login                   |
| PF-03 | User Profile           | Personal information and preferences      |
| PF-04 | Business Profile       | Business, branch and service information  |
| PF-05 | Multi-Tenancy          | Business-level data isolation             |
| PF-06 | Authorization          | Role and permission management            |
| PF-07 | Consent Framework      | Controlled data access and sharing        |
| PF-08 | Data Vault             | Secure personal and business data storage |
| PF-09 | Universal Access Layer | QR, NFC and cross-application access      |
| PF-10 | Notification Service   | Multichannel communication                |
| PF-11 | Event Management       | Event-driven platform interactions        |
| PF-12 | Audit & Governance     | Accountability, security and monitoring   |

## **2. Platform Foundation Architecture**

## **3. Detailed Module Requirements**

### **PF-01 — AALAI Identity Management**

**Purpose:** One digital identity across the entire AALAI ecosystem.

| Feature                | Implementation                                    |
| ---------------------- | ------------------------------------------------- |
| Universal AALAI ID     | Unique identifier for every user and business     |
| Decentralized Identity | DID-based identity representation                 |
| Identity Verification  | Email, mobile and applicable verification methods |
| Digital Identity Card  | QR and NFC-enabled identity                       |
| Identity Federation    | Common identity across applications               |
| Dependent Identity     | Authorized family and dependent profiles          |
| Agent Identity         | Unique identities for registered AI agents        |

**Technology:** Keycloak, PostgreSQL, W3C DID, Verifiable Credentials.

**Deliverable:** AALAI Identity Service.

### **PF-02 — Authentication Management**

- User and business registration
- Mobile OTP and email authentication
- Passkey-based authentication
- Single sign-on (SSO)
- Multi-factor authentication
- QR-based web login
- Device registration
- Session management
- Remote session revocation
- Account recovery

**Technology:** Keycloak, OAuth 2.0, OpenID Connect, WebAuthn, Redis.

### **PF-03 — User Profile Management**

| Profile component     | Information maintained                       |
| --------------------- | -------------------------------------------- |
| Basic profile         | Name, language and contact information       |
| Lifestyle profile     | Interests and lifestyle preferences          |
| Shopping profile      | Shopping preferences and categories          |
| Location profile      | Authorized location preferences              |
| Family profile        | Authorized family relationships              |
| Communication profile | Preferred communication channels             |
| Privacy profile       | Data-sharing preferences                     |
| Service profile       | Connected businesses and subscribed services |

User profiles will provide the foundation for **Personal Digital Twins, Persistent Intelligence and Preference Intelligence** in subsequent phases.

### **PF-04 — Business Profile Management**

- Business registration and verification
- Business category and description
- Organization and branch hierarchy
- Business locations and operating hours
- Employee profiles
- Products and service catalogues
- Business policies
- Business contact information
- ERP connection configuration
- Business QR code
- Activated agentic applications
- Subscription details

**Deliverable:** Centralized Business Profile Service.

### **PF-05 — Multi-Tenant Management**

| Capability             | Implementation                             |
| ---------------------- | ------------------------------------------ |
| Tenant registration    | Unique tenant identity                     |
| Data isolation         | Tenant-scoped queries and storage controls |
| Organization hierarchy | Organization, branch, department           |
| Tenant configuration   | Individual business settings               |
| Tenant administration  | Authorized business administrators         |
| Resource management    | Tenant-specific usage and quotas           |
| Application isolation  | Tenant-scoped app configurations           |

**Technology:** PostgreSQL Row-Level Security, tenant-aware FastAPI middleware, Keycloak.

### **PF-06 — Authorization Framework**

Support both Role-Based Access Control (RBAC) and Attribute-Based Access Control (ABAC).

| Role                   | Authorized scope                     |
| ---------------------- | ------------------------------------ |
| Individual user        | Own profile and services             |
| Business owner         | Business settings and operations     |
| Business administrator | Assigned business administration     |
| Branch manager         | Assigned branch operations           |
| Employee               | Assigned operational activities      |
| AI agent               | Explicitly authorized tools and data |
| Developer              | Authorized application development   |
| Platform administrator | Controlled platform administration   |

**Technology:** Keycloak, Open Policy Agent.

### **PF-07 — AALAI Universal Consent Framework**

1. Business or agent requests data access
2. Consent engine evaluates purpose and scope
3. User approves or rejects
4. Scoped authorization is issued
5. Authorized service accesses permitted data
6. Access is audited and can be revoked

**Core features:**

- Consent request and approval
- Purpose-based consent
- Field-level permissions
- Time-bound permissions
- Read, write and share permissions
- Delegated authorization
- Automatic expiry
- Consent renewal
- Consent revocation
- Access history
- Application trust management

**Technology:** FastAPI, PostgreSQL, Open Policy Agent, Redis.

### **PF-08 — Personal & Business Data Vault**

- Encrypted personal information
- Encrypted business information
- Secure document storage
- Sensitive data classification
- Data minimization
- Field-level access control
- Data retention policies
- Data export and deletion
- Encryption key management
- Backup and recovery

**Technology:** PostgreSQL, S3-compatible storage, Vault or cloud KMS.

### **PF-09 — Universal Access Layer**

| Access mode          | Use case                                       |
| -------------------- | ---------------------------------------------- |
| QR Login             | Login to AALAI web applications                |
| Deep Link            | Open an appropriate agentic service            |
| NFC                  | Connect with physical businesses               |
| Vibe-In              | Enter a business's digital environment         |
| Website Widget       | Access agents from business websites           |
| WhatsApp             | Access services through existing conversations |
| API Access           | Third-party application integration            |
| Edge-Assisted Access | Authorized local business services             |

QR, NFC and deep links should resolve to a common **AALAI resource and service identifier**.

### **PF-10 — Notification Service**

- In-app notifications
- Email notifications
- SMS notifications
- WhatsApp notifications
- Mobile push notifications
- Notification templates
- User communication preferences
- Scheduled reminders
- Event-triggered notifications
- Delivery history and retry management

**Technology:** FastAPI, notification workers, Redis, Firebase Cloud Messaging, WhatsApp Business API and SMTP.

### **PF-11 — Event Management**

Implement a common event-driven foundation for future agentic services.

| Event                 | Example action                     |
| --------------------- | ---------------------------------- |
| `user.registered`     | Initialize profile                 |
| `business.registered` | Create business tenant             |
| `consent.granted`     | Enable authorized access           |
| `consent.revoked`     | Invalidate affected permissions    |
| `branch.created`      | Initialize branch configuration    |
| `user.vibe_in`        | Activate applicable local services |
| `app.activated`       | Configure an agentic application   |
| `session.expired`     | Terminate access                   |
| `profile.updated`     | Refresh authorized context         |

**Technology:** Kafka or a lightweight event broker for the initial deployment, transactional outbox, background workers.

### **PF-12 — Audit, Security & Governance**

- Authentication logs
- Authorization decision logs
- Consent access logs
- User and business activity logs
- Agent activity tracing
- Security alerts
- Data-access monitoring
- API usage tracking
- Tenant-level reporting
- Incident management
- Backup and disaster recovery

**Technology:** OpenTelemetry, Prometheus, Grafana and Loki.

## **4. Database Design**

| Domain         | Key database entities                                       |
| -------------- | ----------------------------------------------------------- |
| Identity       | `identities`, `identity_credentials`, `devices`             |
| Authentication | `sessions`, `login_events`                                  |
| Users          | `users`, `user_profiles`, `user_preferences`, `dependents`  |
| Businesses     | `businesses`, `branches`, `departments`, `employees`        |
| Tenancy        | `tenants`, `tenant_configurations`                          |
| Authorization  | `roles`, `permissions`, `role_assignments`                  |
| Consent        | `consent_requests`, `consent_grants`, `consent_policies`    |
| Data Vault     | `vault_items`, `data_classifications`, `retention_policies` |
| Access         | `qr_sessions`, `resource_identifiers`, `access_tokens`      |
| Notifications  | `notifications`, `notification_templates`, `delivery_logs`  |
| Events         | `event_outbox`, `event_subscriptions`                       |
| Audit          | `audit_events`, `data_access_logs`, `security_events`       |

## **5. Core API Design**

| Method | API                         | Purpose                           |
| ------ | --------------------------- | --------------------------------- |
| POST   | `/users/register`           | Register user                     |
| GET    | `/users/me`                 | Retrieve authorized user profile  |
| PATCH  | `/users/me/preferences`     | Update preferences                |
| POST   | `/businesses`               | Register business                 |
| POST   | `/businesses/{id}/branches` | Create branch                     |
| POST   | `/roles/assign`             | Assign authorized role            |
| POST   | `/consents/request`         | Request consent                   |
| POST   | `/consents/{id}/approve`    | Approve consent                   |
| POST   | `/consents/{id}/revoke`     | Revoke consent                    |
| POST   | `/consents/check`           | Validate permission               |
| POST   | `/auth/qr/session`          | Create QR login session           |
| POST   | `/auth/qr/approve`          | Approve QR login                  |
| POST   | `/vibe-in/resolve`          | Resolve physical business context |
| POST   | `/notifications/send`       | Send authorized notification      |
| GET    | `/audit/events`             | Retrieve authorized audit history |

## **6. Project Repository Structure**

```plaintext
aalai-platform/
├── apps/
│   ├── user-portal/
│   ├── business-portal/
│   ├── admin-portal/
│   └── mobile-app/
├── backend/
│   ├── identity/
│   ├── authentication/
│   ├── user-profile/
│   ├── business-profile/
│   ├── tenancy/
│   ├── authorization/
│   ├── consent/
│   ├── data-vault/
│   ├── universal-access/
│   ├── notifications/
│   ├── events/
│   └── audit/
├── shared/
│   ├── schemas/
│   ├── security/
│   └── sdk/
├── infrastructure/
├── migrations/
├── tests/
└── documentation/
```

Initially, implement these as a **modular monolith**, with independently defined module boundaries, rather than introducing twelve separate microservices immediately.

## **7. Implementation Sequence**

### **Phase 1 implementation checklist** (0/12)

1. Establish repository, environments and CI/CD
2. Implement identity and authentication
3. Implement multi-tenant management
4. Develop user and business profiles
5. Implement roles and authorization
6. Implement consent and data vault
7. Implement universal access and QR login
8. Implement notifications and event management
9. Build user, business and admin portals
10. Implement audit, security and monitoring
11. Perform integration and security testing
12. Integrate existing AALAI applications

## **8. Phase 1 Acceptance Criteria**

| Validation                       | Target                                                      |
| -------------------------------- | ----------------------------------------------------------- |
| Cross-application identity       | Successfully validated                                      |
| Cross-tenant unauthorized access | Zero successful attempts in security testing                |
| Consent enforcement              | 100% of protected interfaces                                |
| Consent revocation               | Enforced on subsequent access within defined revocation SLA |
| Authentication and access audit  | 100% of required events captured                            |
| User and business onboarding     | End-to-end functional                                       |
| QR login                         | Successfully validated                                      |
| Core API documentation           | 100% published                                              |
| Critical workflow testing        | 100% passed                                                 |
| Backup and recovery              | Successfully tested                                         |

## **9. Final Deliverables**

- Business and functional requirements document
- Technical architecture document
- Database schema
- OpenAPI specifications
- UI/UX designs
- Source code and deployment configuration
- Security and consent policies
- Automated test suite
- Integration SDK
- Deployment and operational documentation

**Phase 1 outcome:** AALAI becomes a secure, reusable platform on which all future agentic applications can be built without repeatedly implementing identity, consent, profiles, authorization and communication services.

The 12-module structure, technology selections and modular-monolith approach are recommended architectural decisions, subject to validation against your existing AALAI codebase.
