# Sector guide: other industries

| Sector flag | Who | Long-lived data / signatures | Priority areas |
|---|---|---|---|
| `healthcare` | Hospitals, labs, health-tech, ABDM integrators | Health records (lifetime) | Partner links, data at rest, ABHA/ABDM APIs |
| `telecom` | Operators, CPaaS | Subscriber KYC, lawful-intercept, SIM keys | Core network links, SIM/eSIM provisioning, Aadhaar eKYC |
| `government` | Ministries, PSUs, CII operators | Citizen records, classified data | All areas; CNSA-2.0-style timelines; DST says CII by 2029 |
| `saas` | Fintech/insurtech vendors, B2B SaaS | Customer data under contract | Edge TLS, tokens, CBOM for customers' vendor questionnaires |
| `other` | Manufacturing, retail, education, travel, IoT | Varies | Edge TLS, firmware signing (LMS/XMSS), IoT device keys |

## IoT and OT
Devices often stay in the field for 10–20 years with no crypto agility. Inventory device
identity keys and firmware signing (`area: pki`). Choose PQ-ready secure elements and
LMS/XMSS-capable boot loaders for new hardware **now**.

## Vendors selling to regulated Indian entities
Banks and insurers will ask suppliers for PQ roadmaps (GOV-04). Run
`qready assess --sector saas`, publish the CBOM, and answer questionnaires with evidence:
hybrid TLS enabled, crypto libraries PQC-capable, token migration plan.
