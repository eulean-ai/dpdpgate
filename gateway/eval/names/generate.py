"""Synthetic Indian person-name evaluation set.

Every name is a random combination of common given names and surnames (no real people).
Texts mimic what reaches an LLM at Indian banks, hospitals, insurers and government offices,
in English, Hinglish and native scripts. Hard negatives are names of places, companies,
deities, rivers and schemes that look like person names but are not personal data.

    uv run python eval/names/generate.py > eval/names/names.jsonl
"""

from __future__ import annotations

import json
import random
import sys

# Common given names / surnames by region (romanised). Combinations are synthetic.
GIVEN = {
    "north": [
        "Rahul",
        "Priya",
        "Amit",
        "Neha",
        "Rohit",
        "Pooja",
        "Vikas",
        "Anjali",
        "Sandeep",
        "Kavita",
        "Manoj",
        "Sunita",
        "Deepak",
        "Ritu",
        "Ankit",
        "Shalini",
        "Rajesh",
        "Meenakshi",
        "Arjun",
        "Simran",
    ],
    "punjab": [
        "Gurpreet",
        "Harpreet",
        "Manjeet",
        "Jaspreet",
        "Gurminder",
        "Kuldeep",
        "Navjot",
        "Baljit",
        "Simranjeet",
        "Amarjit",
    ],
    "south": [
        "Karthik",
        "Lakshmi",
        "Venkatesh",
        "Divya",
        "Srinivas",
        "Meera",
        "Murugan",
        "Anitha",
        "Suresh",
        "Revathi",
        "Prakash",
        "Kavya",
        "Ramesh",
        "Bhavani",
        "Arun",
        "Swathi",
    ],
    "east": [
        "Soumitra",
        "Ananya",
        "Debashish",
        "Rituparna",
        "Subhajit",
        "Moumita",
        "Arindam",
        "Tanushree",
        "Biswajit",
        "Sayantani",
    ],
    "west": [
        "Siddharth",
        "Aditi",
        "Tejas",
        "Gauri",
        "Omkar",
        "Sneha",
        "Hardik",
        "Komal",
        "Chirag",
        "Rutuja",
    ],
    "muslim": [
        "Mohammed",
        "Ayesha",
        "Imran",
        "Fatima",
        "Sameer",
        "Zoya",
        "Faizan",
        "Nazia",
        "Arif",
        "Shabnam",
    ],
    "christian": ["Joseph", "Mary", "Thomas", "Anita", "George", "Reena", "Francis", "Sheela"],
    "northeast": ["Lalremruata", "Thangjam", "Pema", "Bijoy", "Rinchen", "Lalchhanhima"],
}
SURNAME = {
    "north": [
        "Sharma",
        "Verma",
        "Gupta",
        "Agarwal",
        "Mishra",
        "Yadav",
        "Chauhan",
        "Srivastava",
        "Tiwari",
        "Saxena",
    ],
    "punjab": ["Singh", "Kaur", "Gill", "Sandhu", "Dhillon", "Grewal", "Sidhu", "Bajwa"],
    "south": [
        "Iyer",
        "Reddy",
        "Nair",
        "Pillai",
        "Rao",
        "Krishnan",
        "Subramanian",
        "Naidu",
        "Menon",
        "Gowda",
    ],
    "east": [
        "Chatterjee",
        "Banerjee",
        "Mukherjee",
        "Das",
        "Ghosh",
        "Bose",
        "Sen",
        "Mahapatra",
        "Saikia",
    ],
    "west": ["Patil", "Deshmukh", "Joshi", "Kulkarni", "Patel", "Shah", "Mehta", "Desai", "Pawar"],
    "muslim": ["Khan", "Shaikh", "Ansari", "Qureshi", "Siddiqui", "Mirza", "Pathan"],
    "christian": ["D'Souza", "Fernandes", "Pereira", "Mathew", "Thomas", "Rodrigues"],
    "northeast": ["Singsit", "Lepcha", "Bhutia", "Hmar", "Sangma", "Meitei"],
}
# Native-script full names (synthetic combinations).
NATIVE = [
    ("hi", "राहुल शर्मा"),
    ("hi", "प्रिया वर्मा"),
    ("hi", "सुनीता यादव"),
    ("hi", "अमित गुप्ता"),
    ("pa", "ਗੁਰਪ੍ਰੀਤ ਕੌਰ"),
    ("pa", "ਹਰਪ੍ਰੀਤ ਸਿੰਘ"),
    ("ta", "முருகன் சுப்பிரமணியன்"),
    ("ta", "லட்சுமி ஐயர்"),
    ("bn", "সৌমিত্র চ্যাটার্জি"),
    ("bn", "অনন্যা ঘোষ"),
    ("mr", "ओंकार पाटील"),
    ("te", "శ్రీనివాస్ రెడ్డి"),
]
NATIVE_TEMPLATES = {
    "hi": [
        "मरीज़ {n} को कल डिस्चार्ज किया गया।",
        "{n} का लोन आवेदन लंबित है, कृपया जांच करें।",
        "ग्राहक {n} ने रिफंड के लिए शिकायत की है।",
    ],
    "pa": ["ਗਾਹਕ {n} ਨੇ ਖਾਤਾ ਬੰਦ ਕਰਨ ਲਈ ਅਰਜ਼ੀ ਦਿੱਤੀ ਹੈ।", "{n} ਦੀ ਪਾਲਿਸੀ ਦਾ ਦਾਅਵਾ ਮਨਜ਼ੂਰ ਹੋ ਗਿਆ।"],
    "ta": ["நோயாளி {n} நாளை வீடு திரும்புவார்.", "வாடிக்கையாளர் {n} கடன் விவரங்களை கேட்டார்."],
    "bn": ["গ্রাহক {n} অ্যাকাউন্টের বিবরণ চেয়েছেন।", "রোগী {n} কে আজ ভর্তি করা হয়েছে।"],
    "mr": ["ग्राहक {n} यांनी कर्जाची माहिती मागितली आहे."],
    "te": ["ఖాతాదారు {n} రుణ వివరాలు అడిగారు."],
}
HONORIFIC = ["", "", "", "Mr. ", "Ms. ", "Mrs. ", "Dr. ", "Shri ", "Smt. ", "Kumari "]

TEMPLATES = [
    "Customer {n} called about a failed UPI refund and wants a callback today.",
    "KYC pending for {n}; address proof uploaded but photo is blurry.",
    "Patient {n}, 54, admitted with chest pain. Refer to cardiology.",
    "Discharge summary: {n} was treated for dengue and is stable.",
    "Claim filed by {n} for cashless hospitalisation at the network hospital.",
    "Please draft a polite reminder to {n} about the overdue EMI.",
    "{n} has requested closure of the savings account and transfer of balance.",
    "Grievance from {n}: pension not credited for three months.",
    "Hi team, {n} from the Pune branch will join the audit call.",
    "Summarise this chat. {n}: my card was charged twice. Agent: sorry, checking now.",
    "bhai {n} ka loan approve hua ya nahi? customer bahut gussa hai",
    "Thanks and regards,\n{n}\nRelationship Manager",
    "Nominee: {n} (spouse). Please update the policy records.",
    "Write a condolence letter to the family of {n}.",
    "Doctor on duty {n} prescribed paracetamol and rest.",
    "Escalate: {n} says the branch refused to accept the cheque deposit.",
    "Translate to Hindi: Dear {n}, your appointment is confirmed for Monday.",
    "Interview feedback for {n}: strong in SQL, weak in system design.",
    "Can you check why {n}'s salary was not credited?",
    "Meeting notes - attendees: {n}, {n2} and the vendor team.",
]

NEGATIVES = [
    "Book a cab from Indira Gandhi International Airport to Nehru Place.",
    "The office moved to Lakshmi Nagar, near the metro station.",
    "Compare loan offers from Bajaj Finance, Tata Capital and Mahindra Finance.",
    "Sir Ganga Ram Hospital and Apollo Hospitals both accept this insurer.",
    "Wish our customers a happy Ganesh Chaturthi and Durga Puja.",
    "Water levels in the Krishna and Kaveri rivers are rising.",
    "Explain the benefits of Pradhan Mantri Jan Dhan Yojana for rural accounts.",
    "Our branch on MG Road will be closed on Saturday.",
    "Lakshmi Vilas Bank merged with DBS Bank India in 2020.",
    "Summarise Godrej Properties' quarterly results.",
    "Gandhinagar and Rajkot are the two new pilot cities.",
    "Mumbai Indians won the match at Wankhede Stadium.",
    "Draft a tweet about Diwali offers on Maruti Suzuki cars.",
    "Rajiv Chowk station has a new exit for Janpath.",
    "The Birla Institute campus hosts the hackathon.",
    "Reliance Jio and Bharti Airtel announced new tariffs.",
    "Shirdi Sai Baba temple trust donated to the relief fund.",
    "Configure the Kotak Mahindra Bank NEFT integration.",
    "Our refund policy allows returns within 30 days.",
    "Patient admitted with fever; continue IV fluids and monitor platelets.",
]


def full_name(r: random.Random) -> str:
    region = r.choice(list(GIVEN))
    style = r.random()
    g, s = r.choice(GIVEN[region]), r.choice(SURNAME[region])
    if style < 0.15:
        return g  # given name only
    if style < 0.25:
        return f"{g[0]}. {s}"  # initial + surname (common in the south)
    if style < 0.32:
        return f"{g} {r.choice(GIVEN['north'])[0]}. {s}"  # middle initial
    name = f"{g} {s}"
    return name.lower() if style > 0.95 else name


def sample(r: random.Random) -> dict[str, object]:
    t = r.choice(TEMPLATES)
    spans = []
    out = ""
    i = 0
    while i < len(t):
        if t.startswith("{n2}", i) or t.startswith("{n}", i):
            key = 4 if t.startswith("{n2}", i) else 3
            h = r.choice(HONORIFIC)
            n = full_name(r)
            out += h
            spans.append({"start": len(out), "end": len(out) + len(n), "label": "PERSON"})
            out += n
            i += key
        else:
            out += t[i]
            i += 1
    return {"text": out, "spans": spans, "kind": "en"}


def main(n: int = 1200, seed: int = 7) -> None:
    r = random.Random(seed)
    rows: list[dict[str, object]] = [sample(r) for _ in range(n)]
    for lang, name in NATIVE:
        for t in NATIVE_TEMPLATES[lang]:
            pre, post = t.split("{n}")
            rows.append(
                {
                    "text": pre + name + post,
                    "spans": [{"start": len(pre), "end": len(pre) + len(name), "label": "PERSON"}],
                    "kind": f"native-{lang}",
                }
            )
    for t in NEGATIVES:
        rows.append({"text": t, "spans": [], "kind": "negative"})
    for row in rows:
        sys.stdout.write(json.dumps(row, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
