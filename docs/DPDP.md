# The DPDP Act, and what it means for using LLMs

India's **Digital Personal Data Protection Act, 2023** (DPDP Act) is the country's first
general law on personal data. Its Rules were notified on 14 November 2025 with an 18-month
phased transition, so most duties of companies apply from around **May 2027**. It covers any
company, of any size or sector, that processes digital personal data in India, and companies
abroad that offer goods or services to people in India (section 3). The main exceptions are
personal or household use and data the person made public themselves.

This page explains the parts that matter when you send data to an AI model. It is a summary to
help you ask the right questions, not legal advice: read the Act and talk to your counsel or DPO.

**Official text**

- [The DPDP Act, 2023](https://egazette.gov.in/WriteReadData/2023/248045.pdf) (Gazette of India,
  PDF), also on [MeitY](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf)
  and [India Code](https://www.indiacode.nic.in/handle/123456789/22037)
- [The DPDP Rules, 2025](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf) (MeitY, PDF)
- [Government summary of the Rules](https://static.pib.gov.in/WriteReadData/specificdocs/documents/2025/nov/doc20251117695301.pdf) (Press Information Bureau, PDF)

## The words the Act uses

| Act | Means | In an LLM app |
|---|---|---|
| Data Principal | the person the data is about | your customer, patient, employee |
| Data Fiduciary | who decides why and how data is processed | your company |
| Data Processor | who processes it on the fiduciary's behalf | the model provider (OpenAI, Anthropic, ...) |
| Personal data | any data about an identifiable person | names, Aadhaar, PAN, phone, account numbers, and more |

## What companies must do (the parts that touch AI)

1. **You stay responsible for what your processors do.** The fiduciary is responsible for
   complying with the Act, including for processing done on its behalf by a processor, and may
   use a processor only under a valid contract (section 8(1), 8(2)). Sending a prompt to a model
   provider does not move the responsibility to them.
2. **Use data only for the purpose the person agreed to** (sections 4 to 7), with a clear notice
   of what is collected and why (section 5). Pasting a customer's full record into a chatbot to
   draft a reply often sends far more than the purpose needs.
3. **Take reasonable security safeguards** to prevent a personal data breach (section 8(5)). A
   breach includes unauthorised disclosure or loss of access, not only hacking (section 2(u)).
4. **Report breaches** to the Data Protection Board and to each affected person (section 8(6)).
   The Rules say people must be told without delay, in plain language: what happened, the likely
   impact and what you are doing about it.
5. **Erase data** once the purpose is served, and make sure your processors erase it too
   (section 8(7)).
6. **Children's data** needs verifiable parental consent, and no tracking, behavioural
   monitoring or targeted advertising aimed at children (section 9).
7. **Sending data abroad** is allowed except to countries the government restricts, and any
   stricter sector law still applies, for example RBI rules for banks (section 16).
8. **Significant Data Fiduciaries** (those the government notifies, based on the volume and
   sensitivity of data they process) have extra duties: a Data Protection Officer based in India,
   an independent data auditor and impact assessments (section 10).

## Penalties

Set by the Data Protection Board after an inquiry, for each breach, up to these limits (the
Schedule, section 33):

| Failure | Up to |
|---|---|
| Reasonable security safeguards to prevent a breach (s. 8(5)) | ₹250 crore |
| Telling the Board and affected people about a breach (s. 8(6)) | ₹200 crore |
| Additional obligations for children (s. 9) | ₹200 crore |
| Additional obligations of a Significant Data Fiduciary (s. 10) | ₹150 crore |
| Any other provision of the Act or Rules | ₹50 crore |

## Why LLMs raise the risk

- Prompts carry whole records: a support chat, a loan file, a discharge summary.
- The provider may log prompts, keep them for abuse monitoring, and process them abroad.
- Employees paste data into AI tools without anyone checking what leaves.
- Once data has reached a provider, you cannot pull it back or prove it was erased.

## Where DPDP Gate helps, and where it does not

| Duty | DPDP Gate |
|---|---|
| Minimum data for the purpose | the model gets `[AADHAAR_1]`, not the number; most prompts work just as well |
| Security safeguards | identifiers never reach the provider, so its logs and any breach there do not contain them |
| Breach scope and reporting | the audit log shows which apps sent which kinds of data, when, without storing the data |
| Evidence for audits and the Board | one record per request: what was found, the rule applied, the decision |
| Credentials | API keys and passwords in prompts are stopped |

It does **not** handle consent, notices, rights requests, erasure, contracts with processors,
cross-border assessments or sector rules, and the rest of each prompt still goes to your
provider. It is one safeguard inside a privacy programme, not compliance by itself. See
[what it does not cover](../README.md#what-it-does-not-cover).
