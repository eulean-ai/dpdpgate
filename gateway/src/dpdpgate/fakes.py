"""Synthetic Indian identifiers with valid checksums. For tests, demos and the playground only.

Every value is randomly generated; none belongs to a real person. Never use real data.
"""

from __future__ import annotations

import random
import string

from .detect.validators import gstin_check_char, luhn_check_digit, verhoeff_check_digit


class Fakes:
    def __init__(self, seed: int | None = None) -> None:
        self.r = random.Random(seed)  # noqa: S311  (not crypto; synthetic data)

    def _digits(self, n: int) -> str:
        return "".join(self.r.choice(string.digits) for _ in range(n))

    def _letters(self, n: int) -> str:
        return "".join(self.r.choice(string.ascii_uppercase) for _ in range(n))

    def aadhaar(self, sep: str = " ") -> str:
        body = str(self.r.randint(2, 9)) + self._digits(10)
        d = body + verhoeff_check_digit(body)
        return sep.join((d[:4], d[4:8], d[8:]))

    def aadhaar_bad_checksum(self) -> str:
        good = self.aadhaar(sep="")
        bad = good[:-1] + str((int(good[-1]) + 1 + self.r.randint(0, 8)) % 10)
        return bad

    def pan(self, holder: str = "P") -> str:
        return self._letters(3) + holder + self._letters(1) + self._digits(4) + self._letters(1)

    def gstin(self) -> str:
        first14 = f"{self.r.randint(1, 37):02d}" + self.pan(holder="C") + "1Z"
        return first14 + gstin_check_char(first14)

    def mobile(self) -> str:
        return str(self.r.randint(6, 9)) + self._digits(9)

    def card(self, prefix: str = "4") -> str:
        body = prefix + self._digits(15 - len(prefix))
        return body + luhn_check_digit(body)

    def ifsc(self) -> str:
        return self._letters(4) + "0" + self._digits(6)

    def upi(self) -> str:
        return f"{self.r.choice(['ravi', 'asha', 'neha', 'arjun'])}{self._digits(3)}@okaxis"

    def email(self) -> str:
        return f"user{self._digits(4)}@example.com"

    def bank_account(self) -> str:
        return self._digits(self.r.randint(11, 16))

    def vehicle(self) -> str:
        state = self.r.choice(["MH", "KA", "DL", "TN"])
        return f"{state} {self.r.randint(1, 50):02d} {self._letters(2)} {self._digits(4)}"

    def passport(self) -> str:
        return (
            self.r.choice("ABCDEFGHJKLMNPRSTUVWY")
            + str(self.r.randint(1, 9))
            + self._digits(5)
            + str(self.r.randint(1, 9))
        )

    def abha_number(self, sep: str = "-") -> str:
        d = str(self.r.randint(1, 9)) + self._digits(13)
        return sep.join((d[:2], d[2:6], d[6:10], d[10:]))

    def abha_address(self) -> str:
        return f"{self.r.choice(['ravi', 'asha', 'neha', 'arjun'])}.{self._digits(4)}@abdm"

    def voter_id(self) -> str:
        return self._letters(3) + self._digits(7)
