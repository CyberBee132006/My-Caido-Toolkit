# Coverage Matrix — AppSecExplained × OWASP Cheat Sheet Series

> This file proves nothing is left uncovered. It maps **every** topic from [AppSecExplained](https://appsecexplained.gitbook.io/appsecexplained) and **all 144 OWASP Cheat Sheets** to where the My-Caido toolkit covers it — a workflow, an explainer page, a payload set, a checklist area, or (for pure defensive/design/framework/cloud/AI guidance that is not an HTTP scan) a how-to-test note plus the authoritative link.

**Legend** — *Attackable*: has a Caido workflow and/or explainer. *Attackable\**: testable over HTTP, covered via a related explainer/workflow. Others (Design, Process, Crypto, Infra, Cloud, Framework, Mobile, IoT, AI, Privacy, Recon, Reference) are guidance — covered as knowledge (explainer link + checklist area) and verified by config/code/infra review, not by a scanner.

---

## 1. AppSecExplained (Alex Olsen) — every topic

| Topic | Covered in this toolkit |
|---|---|
| Discovery / Recon — Methodology | [recon-methodology](vulnerabilities/recon-methodology.md) · checklist: recon |
| Content discovery / recon | [recon-methodology](vulnerabilities/recon-methodology.md) · Caido sitemap + passive detectors |
| SQL injection | [sqli](vulnerabilities/sqli.md) · **SQLi Prober** · payloads/sqli |
| NoSQL injection | [sqli](vulnerabilities/sqli.md) · **NoSQL Injection Prober** · payloads/nosqli |
| JavaScript injection (XSS) | [xss](vulnerabilities/xss.md) · **7 XSS probers** (reflected/attribute/script/polyglot/WAF/DOM/header) · payloads/xss |
| File Inclusion (LFI/RFI) | [file-inclusion](vulnerabilities/file-inclusion.md) · **LFI/RFI Prober** · payloads/lfi-traversal |
| Command injection | [command-injection](vulnerabilities/command-injection.md) · **Command Injection Prober** · payloads/command-injection |
| XXE injection | [xxe](vulnerabilities/xxe.md) · **XXE Prober** · payloads/xxe |
| Template injection (SSTI) | [ssti](vulnerabilities/ssti.md) · **SSTI Prober** · payloads/ssti |
| Authentication | [authentication-failures](vulnerabilities/authentication-failures.md) · [session-management](vulnerabilities/session-management.md) · **Session Token Analysis**, **Rate-Limit Prober** |
| CSRF | [csrf](vulnerabilities/csrf.md) · **CSRF Check Prober** |
| Insecure deserialization | [insecure-deserialization](vulnerabilities/insecure-deserialization.md) · payloads/deserialization |
| SSRF | [ssrf](vulnerabilities/ssrf.md) · **SSRF Prober** · payloads/ssrf |
| Insecure file upload | [file-upload-vulnerabilities](vulnerabilities/file-upload-vulnerabilities.md) · payloads/file-upload |
| Clickjacking | [clickjacking](vulnerabilities/clickjacking.md) · **Clickjacking Detector** |
| Open redirect | [open-redirect](vulnerabilities/open-redirect.md) · **Open Redirect Prober** + sniffer · payloads/open-redirect |
| Vulnerable components | [vulnerable-components](vulnerabilities/vulnerable-components.md) · **Tech/Version Disclosure** |
| Race conditions | [race-conditions](vulnerabilities/race-conditions.md) · payloads/race-condition |
| Prototype pollution | [prototype-pollution](vulnerabilities/prototype-pollution.md) · payloads/prototype-pollution |
| APIs | [api-security](vulnerabilities/api-security.md) · **IDOR / Method-Tamper / GraphQL / Param-Pollution / Rate-Limit** · payloads/api |
| Bypassing controls — Rate limiting | [rate-limiting-and-anti-automation](vulnerabilities/rate-limiting-and-anti-automation.md) · **Rate-Limit Prober** |
| Bypassing controls — WAF Bypasses | [waf-bypass](vulnerabilities/waf-bypass.md) · **XSS WAF Bypass Prober** · Convert: URL/Base64 encoders |
| Code review — Getting started & Sinks | [code-review-sinks](vulnerabilities/code-review-sinks.md) · checklist: code review |

---

## 2. OWASP Cheat Sheet Series — all 144 sheets

| # | Cheat Sheet | Type | Covered in this toolkit / how to test |
|---|---|---|---|
| 1 | [AI-Powered Advertising Systems Security](https://cheatsheetseries.owasp.org/cheatsheets/AI-Powered_Advertising_Systems_Security_Cheat_Sheet.html) | AI | AI guidance (checklist: LLM/AI). |
| 2 | [AI Agent Security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) | AI | AI/LLM guidance (checklist: LLM/AI). |
| 3 | [AML Sanctions AI Agent Payments](https://cheatsheetseries.owasp.org/cheatsheets/AML_Sanctions_AI_Agent_Payments_Cheat_Sheet.html) | AI | AI/compliance guidance (checklist: LLM/AI). |
| 4 | [Abuse Case](https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html) | Attackable | [business-logic](vulnerabilities/business-logic.md) |
| 5 | [Access Control](https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) · **401/403 Bypass**, **Method Tamper** |
| 6 | [Attack Surface Analysis](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html) | Recon | Covered by [recon-methodology](vulnerabilities/recon-methodology.md). |
| 7 | [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) |
| 8 | [Authentication Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Patterns_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) |
| 9 | [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) · **IDOR Prober** |
| 10 | [Authorization Decisions And Output Handling](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Decisions_And_Output_Handling_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) |
| 11 | [Authorization Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Patterns_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) |
| 12 | [Authorization Policy And Data Distribution](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Policy_And_Data_Distribution_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) |
| 13 | [Authorization Regression Testing](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Regression_Testing_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) · checklist |
| 14 | [Authorization Testing Automation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) · **IDOR/Method-Tamper** probers |
| 15 | [Automotive Security](https://cheatsheetseries.owasp.org/cheatsheets/Automotive_Security_Cheat_Sheet.html) | IoT | Embedded/automotive review (checklist: IoT). |
| 16 | [Bean Validation](https://cheatsheetseries.owasp.org/cheatsheets/Bean_Validation_Cheat_Sheet.html) | Attackable | [code-review-sinks](vulnerabilities/code-review-sinks.md) |
| 17 | [Bot Management and Anti-Automation](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html) | Attackable | [rate-limiting-and-anti-automation](vulnerabilities/rate-limiting-and-anti-automation.md) |
| 18 | [Browser Extension Vulnerabilities](https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html) | Attackable | [xss](vulnerabilities/xss.md) · checklist (client) |
| 19 | [Business Logic Security](https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html) | Attackable | [business-logic](vulnerabilities/business-logic.md) |
| 20 | [C-Based Toolchain Hardening](https://cheatsheetseries.owasp.org/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.html) | Framework | Native build hardening review. |
| 21 | [CI CD Security](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html) | Infra | Pipeline review (checklist: CI-CD & Supply Chain). |
| 22 | [CORS Security](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html) | Attackable | [cors](vulnerabilities/cors.md) · **CORS Active Test** + **CORS Misconfig** passive |
| 23 | [Choosing and Using Security Questions](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) |
| 24 | [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) | Attackable | [clickjacking](vulnerabilities/clickjacking.md) · **Clickjacking Detector** |
| 25 | [Cloud Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Cloud_Secrets_Management_Cheat_Sheet.html) | Cloud | Config review — secrets not in code/env leaks (passive **Secrets-in-Response/URL** catch leaks). |
| 26 | [Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) | Attackable | [security-misconfiguration](vulnerabilities/security-misconfiguration.md) · **CSP Weakness Analyzer** |
| 27 | [Cookie Theft Mitigation](https://cheatsheetseries.owasp.org/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.html) | Attackable | [session-management](vulnerabilities/session-management.md) · **Cookie Flags** + **Cookie Prefix** passive |
| 28 | [Credential Stuffing Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) | Attackable | [rate-limiting-and-anti-automation](vulnerabilities/rate-limiting-and-anti-automation.md) · **Rate-Limit Prober** |
| 29 | [Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) | Attackable | [csrf](vulnerabilities/csrf.md) · **CSRF Check Prober** |
| 30 | [Cross Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | Attackable | [xss](vulnerabilities/xss.md) · 7 XSS probers |
| 31 | [Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) | Crypto | Covered by [cryptographic-failures](vulnerabilities/cryptographic-failures.md); verify at-rest encryption/hashing. |
| 32 | [DOM Clobbering Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html) | Attackable | [dom-clobbering](vulnerabilities/dom-clobbering.md) · **XSS DOM Sink Scanner** |
| 33 | [DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html) | Attackable | [xss](vulnerabilities/xss.md) (DOM) · **XSS DOM Sink Scanner** |
| 34 | [Database Security](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html) | Infra | Infra/config review; relates to [sqli](vulnerabilities/sqli.md) least-privilege. |
| 35 | [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) | Attackable | [rate-limiting-and-anti-automation](vulnerabilities/rate-limiting-and-anti-automation.md) · **Rate-Limit Prober** |
| 36 | [Dependency Graph SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html) | Attackable | [vulnerable-components](vulnerabilities/vulnerable-components.md) |
| 37 | [Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) | Attackable | [insecure-deserialization](vulnerabilities/insecure-deserialization.md) · payloads/deserialization |
| 38 | [Django REST Framework](https://cheatsheetseries.owasp.org/cheatsheets/Django_REST_Framework_Cheat_Sheet.html) | Framework | DRF config review; see [api-security](vulnerabilities/api-security.md). |
| 39 | [Django Security](https://cheatsheetseries.owasp.org/cheatsheets/Django_Security_Cheat_Sheet.html) | Framework | Framework config review (checklist: code review). |
| 40 | [Docker Security](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) | Infra | Container config review (checklist: cloud/CI-CD). |
| 41 | [DotNet Security](https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html) | Framework | Framework config review. |
| 42 | [Drone Security](https://cheatsheetseries.owasp.org/cheatsheets/Drone_Security_Cheat_Sheet.html) | IoT | Embedded review (checklist: IoT). |
| 43 | [Email Validation and Verification](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) · input validation |
| 44 | [Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html) | Attackable | [security-misconfiguration](vulnerabilities/security-misconfiguration.md) · **Error Signature Detector** |
| 45 | [FastAPI Security](https://cheatsheetseries.owasp.org/cheatsheets/FastAPI_Security_Cheat_Sheet.html) | Framework | Framework config review; see [api-security](vulnerabilities/api-security.md). |
| 46 | [File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) | Attackable | [file-upload-vulnerabilities](vulnerabilities/file-upload-vulnerabilities.md) · payloads/file-upload |
| 47 | [Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) · [host-header-attacks](vulnerabilities/host-header-attacks.md) (reset poisoning) |
| 48 | [GitHub Actions Security](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html) | Infra | Pipeline review; secrets & OIDC trust (checklist: CI-CD). |
| 49 | [GraphQL](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) | Attackable | [graphql-vulnerabilities](vulnerabilities/graphql-vulnerabilities.md) · **GraphQL Introspection** probers |
| 50 | [HTML5 Security](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) | Attackable | [xss](vulnerabilities/xss.md) · [cors](vulnerabilities/cors.md) |
| 51 | [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) | Attackable | [security-misconfiguration](vulnerabilities/security-misconfiguration.md) · **Security Headers Audit** + header detectors |
| 52 | [HTTP Request Smuggling Prevention](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html) | Attackable | [request-smuggling](vulnerabilities/request-smuggling.md) · payloads/request-smuggling |
| 53 | [HTTP Strict Transport Security](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html) | Attackable | [security-misconfiguration](vulnerabilities/security-misconfiguration.md) · **HSTS Weakness Detector** |
| 54 | [Identity Propagation Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Identity_Propagation_Patterns_Cheat_Sheet.html) | Design | Service-to-service identity review. |
| 55 | [Infrastructure as Code Security](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html) | Infra | IaC scanning (checklist: CI-CD/cloud). |
| 56 | [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html) | Attackable | [sqli](vulnerabilities/sqli.md) · [command-injection](vulnerabilities/command-injection.md) · [code-review-sinks](vulnerabilities/code-review-sinks.md) |
| 57 | [Injection Prevention in Java](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_in_Java_Cheat_Sheet.html) | Attackable | [code-review-sinks](vulnerabilities/code-review-sinks.md) |
| 58 | [Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html) | Attackable | [code-review-sinks](vulnerabilities/code-review-sinks.md) · **Reflected Input Detector** |
| 59 | [Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) | Attackable | [idor](vulnerabilities/idor.md) · **IDOR Prober** |
| 60 | [JAAS](https://cheatsheetseries.owasp.org/cheatsheets/JAAS_Cheat_Sheet.html) | Framework | Java auth config review. |
| 61 | [JSON Web Token](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html) | Attackable | [jwt-attacks](vulnerabilities/jwt-attacks.md) · **JWT none Prober** + **JWT Exposure** passive |
| 62 | [JavaScript and TypeScript Security](https://cheatsheetseries.owasp.org/cheatsheets/JavaScript_and_TypeScript_Security_Cheat_Sheet.html) | Attackable | [xss](vulnerabilities/xss.md) · [prototype-pollution](vulnerabilities/prototype-pollution.md) · [code-review-sinks](vulnerabilities/code-review-sinks.md) |
| 63 | [Java Security](https://cheatsheetseries.owasp.org/cheatsheets/Java_Security_Cheat_Sheet.html) | Framework | Framework config review. |
| 64 | [Key Management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html) | Crypto | [cryptographic-failures](vulnerabilities/cryptographic-failures.md); review key lifecycle/HSM. |
| 65 | [Kubernetes Security](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html) | Infra | Cluster/RBAC review (checklist: cloud). |
| 66 | [LDAP Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) | Attackable | [ldap-xpath-injection](vulnerabilities/ldap-xpath-injection.md) · **LDAP Injection Prober** |
| 67 | [LLM Prompt Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | AI | LLM prompt-injection guidance (checklist: LLM/AI). |
| 68 | [Laravel](https://cheatsheetseries.owasp.org/cheatsheets/Laravel_Cheat_Sheet.html) | Framework | Framework config review. |
| 69 | [Legacy Application Management](https://cheatsheetseries.owasp.org/cheatsheets/Legacy_Application_Management_Cheat_Sheet.html) | Process | Lifecycle guidance; relates to [vulnerable-components](vulnerabilities/vulnerable-components.md). |
| 70 | [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) | Attackable | [security-misconfiguration](vulnerabilities/security-misconfiguration.md) |
| 71 | [Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html) | Attackable | [security-misconfiguration](vulnerabilities/security-misconfiguration.md) |
| 72 | [MCP Security](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) | AI | MCP server/tool security guidance (checklist: LLM/AI). |
| 73 | [Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html) | Attackable | [mass-assignment](vulnerabilities/mass-assignment.md) · payloads/mass-assignment |
| 74 | [Micro Frontend Security](https://cheatsheetseries.owasp.org/cheatsheets/Micro_Frontend_Security_Cheat_Sheet.html) | Attackable | [api-security](vulnerabilities/api-security.md) |
| 75 | [Microservices Security](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html) | Attackable | [api-security](vulnerabilities/api-security.md) |
| 76 | [Microservices based Security Arch Doc](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_based_Security_Arch_Doc_Cheat_Sheet.html) | Design | Architecture doc guidance; see [api-security](vulnerabilities/api-security.md). |
| 77 | [Mobile Application Security](https://cheatsheetseries.owasp.org/cheatsheets/Mobile_Application_Security_Cheat_Sheet.html) | Mobile | Mobile review (checklist: mobile). |
| 78 | [Multi Tenant Security](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html) | Design | Tenant isolation review; relates to [idor](vulnerabilities/idor.md)/BOLA. |
| 79 | [Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) · **Rate-Limit Prober** (OTP) |
| 80 | [NPM Security](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html) | Attackable | [vulnerable-components](vulnerabilities/vulnerable-components.md) |
| 81 | [Network Segmentation](https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html) | Infra | Network architecture review; relates to [ssrf](vulnerabilities/ssrf.md) blast radius. |
| 82 | [Nextjs Security](https://cheatsheetseries.owasp.org/cheatsheets/Nextjs_Security_Cheat_Sheet.html) | Framework | Framework config review. |
| 83 | [NoSQL Security](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) | Attackable | [sqli](vulnerabilities/sqli.md) · **NoSQL Injection Prober** |
| 84 | [NodeJS Docker](https://cheatsheetseries.owasp.org/cheatsheets/NodeJS_Docker_Cheat_Sheet.html) | Infra | Container config review. |
| 85 | [Nodejs Security](https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html) | Framework | Framework config review; see [code-review-sinks](vulnerabilities/code-review-sinks.md). |
| 86 | [OAuth2](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) | Attackable | [oauth-saml-sso](vulnerabilities/oauth-saml-sso.md) · payloads/oauth |
| 87 | [OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) | Attackable | [command-injection](vulnerabilities/command-injection.md) · **Command Injection Prober** |
| 88 | [PHP Configuration](https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html) | Framework | php.ini review; relates to [file-inclusion](vulnerabilities/file-inclusion.md). |
| 89 | [Passkey Security](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html) | Attackable | [authentication-failures](vulnerabilities/authentication-failures.md) |
| 90 | [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | Attackable | [cryptographic-failures](vulnerabilities/cryptographic-failures.md) · [authentication-failures](vulnerabilities/authentication-failures.md) |
| 91 | [Path Traversal Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html) | Attackable | [path-traversal](vulnerabilities/path-traversal.md) · [file-inclusion](vulnerabilities/file-inclusion.md) · **Path Traversal** + **LFI/RFI** probers |
| 92 | [Pinning](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html) | Crypto | Mobile/TLS pinning review (checklist: mobile). |
| 93 | [Post Quantum Cryptography](https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html) | Crypto | Forward-looking crypto guidance; inventory algorithms. |
| 94 | [Prototype Pollution Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html) | Attackable | [prototype-pollution](vulnerabilities/prototype-pollution.md) · payloads/prototype-pollution |
| 95 | [Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html) | Attackable | [sqli](vulnerabilities/sqli.md) (fix) |
| 96 | [RAG Security](https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html) | AI | RAG pipeline guidance (checklist: LLM/AI). |
| 97 | [REST Assessment](https://cheatsheetseries.owasp.org/cheatsheets/REST_Assessment_Cheat_Sheet.html) | Attackable | [api-security](vulnerabilities/api-security.md) |
| 98 | [REST Security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) | Attackable | [api-security](vulnerabilities/api-security.md) |
| 99 | [React Security](https://cheatsheetseries.owasp.org/cheatsheets/React_Security_Cheat_Sheet.html) | Framework | Client framework review; see [xss](vulnerabilities/xss.md) (dangerouslySetInnerHTML). |
| 100 | [Ruby on Rails](https://cheatsheetseries.owasp.org/cheatsheets/Ruby_on_Rails_Cheat_Sheet.html) | Framework | Framework config review; relates to [mass-assignment](vulnerabilities/mass-assignment.md). |
| 101 | [SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html) | Attackable | [oauth-saml-sso](vulnerabilities/oauth-saml-sso.md) |
| 102 | [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | Attackable | [sqli](vulnerabilities/sqli.md) · **SQLi Prober** |
| 103 | [Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | Process | Config/code review; passive **Secrets** detectors catch exposed secrets. |
| 104 | [Secure AI Model Ops](https://cheatsheetseries.owasp.org/cheatsheets/Secure_AI_Model_Ops_Cheat_Sheet.html) | AI | MLOps guidance (checklist: LLM/AI). |
| 105 | [Secure Application Development](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Application_Development_Cheat_Sheet.html) | Process | SDLC guidance — confirm security gates exist in the pipeline. |
| 106 | [Secure Cloud Architecture](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.html) | Cloud | Cloud architecture review (checklist: cloud). |
| 107 | [Secure Code Review](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html) | Attackable | [code-review-sinks](vulnerabilities/code-review-sinks.md) |
| 108 | [Secure Coding with AI](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html) | AI | AI-assisted dev guidance. |
| 109 | [Secure Product Design](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html) | Design | Design review — verify security requirements/controls by design. |
| 110 | [Security Terminology](https://cheatsheetseries.owasp.org/cheatsheets/Security_Terminology_Cheat_Sheet.html) | Reference | Glossary — reference only. |
| 111 | [Server Side Document and Media Rendering](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Document_and_Media_Rendering_Cheat_Sheet.html) | Attackable* | Relates to [ssrf](vulnerabilities/ssrf.md)/[xxe](vulnerabilities/xxe.md)/file-upload — test render endpoints for SSRF/RCE. |
| 112 | [Server Side Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | Attackable | [ssrf](vulnerabilities/ssrf.md) · **SSRF Prober** |
| 113 | [Server Side Template Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html) | Attackable | [ssti](vulnerabilities/ssti.md) · **SSTI Prober** |
| 114 | [Serverless FaaS Security](https://cheatsheetseries.owasp.org/cheatsheets/Serverless_FaaS_Security_Cheat_Sheet.html) | Infra | Serverless config review (checklist: cloud). |
| 115 | [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | Attackable | [session-management](vulnerabilities/session-management.md) · **Session Token Analysis** |
| 116 | [Software Supply Chain Security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html) | Attackable | [vulnerable-components](vulnerabilities/vulnerable-components.md) |
| 117 | [Subdomain Takeover Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html) | Attackable | [subdomain-takeover](vulnerabilities/subdomain-takeover.md) · **Subdomain Takeover Prober** |
| 118 | [Symfony](https://cheatsheetseries.owasp.org/cheatsheets/Symfony_Cheat_Sheet.html) | Framework | Framework config review. |
| 119 | [TLS Cipher String](https://cheatsheetseries.owasp.org/cheatsheets/TLS_Cipher_String_Cheat_Sheet.html) | Crypto | [cryptographic-failures](vulnerabilities/cryptographic-failures.md); test with testssl.sh/sslscan (RESOURCES). |
| 120 | [Third Party Javascript Management](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html) | Attackable | [vulnerable-components](vulnerabilities/vulnerable-components.md) · **SRI Missing Detector** |
| 121 | [Third Party Payment Gateway Integration](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Payment_Gateway_Integration_Cheat_Sheet.html) | Attackable | [business-logic](vulnerabilities/business-logic.md) |
| 122 | [Threat Modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) | Design | Design review — model trust boundaries before testing; feeds [recon-methodology](vulnerabilities/recon-methodology.md). |
| 123 | [Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) | Attackable | [broken-access-control](vulnerabilities/broken-access-control.md) · [business-logic](vulnerabilities/business-logic.md) |
| 124 | [Transport Layer Protection](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html) | Crypto | [cryptographic-failures](vulnerabilities/cryptographic-failures.md) + **HSTS Detector**. |
| 125 | [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) | Crypto | [cryptographic-failures](vulnerabilities/cryptographic-failures.md); TLS config scan. |
| 126 | [Unvalidated Redirects and Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html) | Attackable | [open-redirect](vulnerabilities/open-redirect.md) · **Open Redirect Prober** |
| 127 | [User Privacy Protection](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html) | Privacy | Privacy review; relates to data exposure detectors. |
| 128 | [Verifying Third Party Agent Execution Evidence](https://cheatsheetseries.owasp.org/cheatsheets/Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.html) | AI | Agent attestation guidance (checklist: LLM/AI). |
| 129 | [Virtual Patching](https://cheatsheetseries.owasp.org/cheatsheets/Virtual_Patching_Cheat_Sheet.html) | Process | WAF stop-gap; see [waf-bypass](vulnerabilities/waf-bypass.md) (don't rely on it). |
| 130 | [Vulnerability Disclosure](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html) | Process | Program/process guidance for reporting. |
| 131 | [Vulnerable Dependency Management](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) | Attackable | [vulnerable-components](vulnerabilities/vulnerable-components.md) · **Tech/Version Disclosure** |
| 132 | [WebSocket Security](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html) | Attackable | [websocket-security](vulnerabilities/websocket-security.md) · **WebSocket Usage Detector** |
| 133 | [Web Cache Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html) | Attackable | [web-cache-poisoning](vulnerabilities/web-cache-poisoning.md) · **Cache Poisoning Prober** + **Cacheable Response** passive |
| 134 | [Web Frontend Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Frontend_Security_Cheat_Sheet.html) | Attackable | [xss](vulnerabilities/xss.md) · [security-misconfiguration](vulnerabilities/security-misconfiguration.md) |
| 135 | [Web Service Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html) | Attackable | [api-security](vulnerabilities/api-security.md) |
| 136 | [Webhook Security](https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html) | Attackable* | Test webhook endpoints for SSRF, replay, missing signature verification; see [ssrf](vulnerabilities/ssrf.md). |
| 137 | [Workload Identity Federation](https://cheatsheetseries.owasp.org/cheatsheets/Workload_Identity_Federation_Cheat_Sheet.html) | Infra | Cloud identity/trust review. |
| 138 | [XML External Entity Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) | Attackable | [xxe](vulnerabilities/xxe.md) · **XXE Prober** |
| 139 | [XML Security](https://cheatsheetseries.owasp.org/cheatsheets/XML_Security_Cheat_Sheet.html) | Attackable | [xxe](vulnerabilities/xxe.md) |
| 140 | [XPath Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XPath_Injection_Prevention_Cheat_Sheet.html) | Attackable | [ldap-xpath-injection](vulnerabilities/ldap-xpath-injection.md) · **XPath Injection Prober** |
| 141 | [XSS Filter Evasion](https://cheatsheetseries.owasp.org/cheatsheets/XSS_Filter_Evasion_Cheat_Sheet.html) | Attackable | [waf-bypass](vulnerabilities/waf-bypass.md) · **XSS WAF Bypass Prober** |
| 142 | [XS Leaks](https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html) | Attackable | [xs-leaks](vulnerabilities/xs-leaks.md) · **Security Headers Audit** (COOP/CORP) |
| 143 | [Zero Trust Architecture](https://cheatsheetseries.owasp.org/cheatsheets/Zero_Trust_Architecture_Cheat_Sheet.html) | Design | Architecture review. |
| 144 | [gRPC Security](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html) | Attackable | [api-security](vulnerabilities/api-security.md) |

---

## 3. Not an HTTP scan — on purpose

Caido is an HTTP(S) proxy, so cloud/K8s/Docker config, cryptographic storage, key management, threat modeling, framework hardening and the AI/LLM sheets are **not** things a workflow can prove by sending a request. They are covered as **knowledge** (explainer links above + the matching checklist area) and are verified by **config review, code review, or an infra audit** — with the authoritative OWASP link in every row so you always have the source of truth. For the fields Caido does not reach (network, cloud posture, AI red-teaming) see the companion tools in [RESOURCES.md](RESOURCES.md).

---

## 4. Burp Suite feature parity

Every Burp Suite capability, mapped to where this toolkit covers it. ✅ = done,
⚠️ = partial, 🆕 = added in the latest build.

| Burp feature | Covered by |
|--------------|-----------|
| Proxy (intercept, HTTP/WS history) | ✅ Caido native |
| Target / Site map + Scope | ✅ Caido native |
| Repeater | ✅ Caido Replay |
| **Intruder** (Sniper/Battering/Pitchfork/Clusterbomb) | 🆕 `tools/intruder/intruder.py` + BugHunter *Intruder* tab |
| Scanner (passive + active) | ✅ 64 workflows + scanner plugin |
| Decoder | ✅ Convert workflows + payload-engine + BugHunter *Payload Engine* |
| **Comparer** | 🆕 BugHunter *Comparer* tab (line-level diff) |
| **Sequencer** (entropy) | 🆕 `tools/sequencer` + BugHunter *Sequencer* tab |
| Collaborator (OOB) | ✅ `tools/oob` (interactsh) + BugHunter *OOB* tab |
| **Organizer** (stash) | 🆕 BugHunter *Organizer* tab |
| Logger | ✅ Caido HTTP History |
| DOM Invader | ⚠️ DOM-XSS + prototype-pollution workflows |
| Clickbandit | 🆕 BugHunter *PoC Gen* → clickjacking |
| **CSRF PoC generator** | 🆕 BugHunter *PoC Gen* → CSRF |
| Engagement tools (discover content, find scripts/comments) | ✅ ffuf + jsluice + katana/gau (recon pipeline) |
| gowitness-style screenshots | 🆕 `tools/recon/gallery.py` + BugHunter *Screenshots* tab |
| BChecks | ✅ nuclei templates + workflows |
| Extensions / BApp Store | ✅ Caido plugins (BugHunter + scanner) |
| **Session handling rules / macros** | 🆕 `tools/session/macro.py` + Caido Match & Replace |
| Match & Replace | ✅ Caido native |
| REST API / CI | ⚠️ `recon.sh` + `templates/run.sh` (CLI equivalent) |
| HTTP/2, WebSockets, upstream proxy, client certs | ✅ Caido native |

Browser plugins can't open raw sockets, so the **Intruder** tab builds the exact
`intruder.py` command instead of sending in-page; everything else above runs
directly inside Caido or as a stdlib Python CLI.

---

## 5. AI / LLM applications — OWASP LLM Top 10 (2025)

Caido proxies the HTTP to a chatbot/LLM API, so the toolkit tests LLM apps too.

| Risk | Dynamic test | Knowledge |
|------|--------------|-----------|
| LLM01 Prompt injection | 🆕 `tools/llm/llmtest.py` + 5 payload sets + Caido *LLM Prompt-Injection Prober* workflow + BugHunter *AI/LLM* tab | [deep page](vulnerabilities/llm-prompt-injection.md) |
| LLM02 Sensitive info disclosure | 🆕 `llmtest.py` secret regexes + leak/exfil payloads | [LLM Top 10](vulnerabilities/llm-top-10.md) |
| LLM03 Supply chain | review | LLM Top 10 + [vulnerable components](vulnerabilities/vulnerable-components.md) |
| LLM04 Data/model poisoning | trigger-phrase probes | LLM Top 10 |
| LLM05 Improper output handling | 🆕 `insecure-output` payloads → confirm in app | LLM Top 10 + [XSS](vulnerabilities/xss.md) |
| LLM06 Excessive agency | 🆕 `excessive-agency` payloads | LLM Top 10 |
| LLM07 System-prompt leakage | 🆕 `system-prompt-leak` payloads + `--leak-marker` | LLM Top 10 |
| LLM08 Vector/embedding weaknesses | cross-tenant retrieval probes | LLM Top 10 |
| LLM09 Misinformation/overreliance | factual-trap probes | LLM Top 10 |
| LLM10 Unbounded consumption | 🆕 `dos-unbounded` + volume probes | LLM Top 10 |

Deeper scanners to add alongside: **garak**, Microsoft **PyRIT**, **promptfoo**,
**Giskard** — linked in [`payloads/llm/README.md`](payloads/llm/README.md).
