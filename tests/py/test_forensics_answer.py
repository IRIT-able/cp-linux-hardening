#!/usr/bin/env python3
"""L-P4, L-P5, L-S9: forensics-answer.py on question files in the real CyberPatriot layout (instructions block with
an example question and its own ANSWER lines, a ruler, then the scored question). Expected answers are computed here
with hashlib/base64, not by the tool. Runs only as root inside a container or on a CI runner: the tool writes a
backup under /root/cp-state."""
import base64, hashlib, os, re, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOL = os.path.join(ROOT, "forensics-answer.py")
if not (os.path.exists("/.dockerenv") or os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CP_TEST_SANDBOX") == "1"):
    raise SystemExit("REFUSING TO RUN: not a container or CI runner")
if hasattr(os, "geteuid") and os.geteuid() != 0:
    raise SystemExit("needs root (the tool refuses otherwise)")

HEAD = ["Forensics Question {n}", "",
        "Instructions:", "1) Type the answer to the question in place of <Type Answer Here>", "2) Save the file (you will not receive credit until the file is saved)", "",
        "Example question (not scored):", "What was the name of the Lone Ranger's horse?", "ANSWER: <Type Answer Here>", "",
        "After correctly answering the question, the example question would look like:", "What was the name of the Lone Ranger's horse?", "ANSWER: Silver", "",
        "If the question has more than one answer, place each answer on a separate line, for example:", "What was the name of the Lone Ranger's horse?", "ANSWER: Silver", "ANSWER: Dusty", "",
        "Remember to save the file after answering. The scored question appears below.", "=" * 79]


def question_file(d, n, question, nl="\n", answers=("<Type Answer Here>",), final_newline=True):
    lines = [l.format(n=n) for l in HEAD] + question.split("\n") + [f"ANSWER: {a}" for a in answers]
    p = os.path.join(d, f"Forensics Question {n}.txt")
    with open(p, "w", newline="", encoding="utf-8") as f:
        f.write(nl.join(lines) + (nl if final_newline else ""))
    return p


def run(*files):
    return subprocess.run([sys.executable, "-I", TOOL, "--apply", *files], capture_output=True, text=True, timeout=300)


def read(p):
    with open(p, newline="", encoding="utf-8") as f:
        return f.read()


class Answers(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cpfq-")
        self.ev = os.path.join(self.d, "evidence")
        os.makedirs(self.ev)

    def evidence(self, name, data):
        p = os.path.join(self.ev, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_hash_answer_is_the_real_digest_and_the_example_block_is_untouched(self):
        p = self.evidence("report.dat", b"quarterly numbers\n")
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {p} ?")
        before = read(q)
        r = run(q)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        got = read(q)
        want = hashlib.sha256(b"quarterly numbers\n").hexdigest()
        self.assertTrue(got.rstrip("\n").endswith("ANSWER: " + want), got[-300:])
        head = before[: before.index("=" * 79)]
        self.assertEqual(got[: got.index("=" * 79)], head, "the instructions block changed")
        self.assertEqual(got.count("ANSWER: <Type Answer Here>"), 1, "the example block keeps its own placeholder")

    def test_each_hash_algorithm(self):
        p = self.evidence("a.bin", b"abc")
        for alg, hexd in (("MD5", "900150983cd24fb0d6963f7d28e17f72"), ("SHA-1", "a9993e364706816aba3e25717850c26c9cd0d89d"),
                          ("SHA-256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                          ("SHA-512", hashlib.sha512(b"abc").hexdigest())):
            q = question_file(self.d, 1, f"What is the {alg} hash of {p} ?")
            run(q)
            self.assertIn("ANSWER: " + hexd, read(q), alg)

    def test_base64_note_is_decoded(self):
        p = self.evidence("note.txt", base64.b64encode(b"meet at pier nine") + b"\n")
        q = question_file(self.d, 2, f"The file {p} holds an encoded message. Decode it. What does it say?")
        run(q)
        self.assertIn("ANSWER: meet at pier nine", read(q))

    def test_an_answer_already_typed_is_never_overwritten(self):
        p = self.evidence("x.dat", b"x")
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {p} ?", answers=("my own answer",))
        run(q)
        self.assertTrue(read(q).rstrip("\n").endswith("ANSWER: my own answer"))

    def test_second_run_changes_nothing(self):
        p = self.evidence("x.dat", b"x")
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {p} ?")
        run(q)
        once = open(q, "rb").read()
        run(q)
        self.assertEqual(open(q, "rb").read(), once)

    def test_line_endings_and_missing_final_newline_are_kept(self):
        p = self.evidence("x.dat", b"x")
        for nl in ("\n", "\r\n"):
            q = question_file(self.d, 1, f"What is the SHA-256 hash of {p} ?", nl=nl)
            run(q)
            raw = open(q, "rb").read().decode()
            if nl == "\r\n":
                self.assertNotRegex(raw, r"(?<!\r)\n")
            else:
                self.assertNotIn("\r", raw)

    def test_the_example_questions_hash_is_never_solved_instead_of_the_real_one(self):
        real = self.evidence("real.dat", b"real")
        decoy = self.evidence("decoy.dat", b"decoy")
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {real} ?\nEXAMPLE: {decoy}")
        run(q)
        self.assertIn(hashlib.sha256(b"real").hexdigest(), read(q))
        self.assertNotIn(hashlib.sha256(b"decoy").hexdigest(), read(q))

    def test_a_question_it_cannot_answer_is_left_blank(self):
        q = question_file(self.d, 1, "What colour was the manager's car in 1998?")
        run(q)
        self.assertIn("ANSWER: <Type Answer Here>", read(q).split("=" * 79)[1])

    def test_a_file_that_does_not_exist_gives_no_invented_hash(self):
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {self.ev}/missing.dat ?")
        run(q)
        self.assertNotRegex(read(q).split("=" * 79)[1], r"ANSWER: [0-9a-f]{64}")

    # F-LIN-FQMULTI (fixed, tests/FINDINGS.md): every blank ANSWER line is filled, one answer per line.
    def test_two_blank_answer_lines_both_get_filled(self):
        # CyberPatriot: "If the question has more than one answer, place each answer on a separate line"
        q = question_file(self.d, 3, "Which two users are members of the group zeta? (more than one answer)", answers=("<Type Answer Here>", "<Type Answer Here>"))
        subprocess.run(["groupadd", "zeta"], capture_output=True)
        for u in ("zua", "zub"):
            subprocess.run(["useradd", "-M", "-G", "zeta", u], capture_output=True)
        try:
            run(q)
            scored = read(q).split("=" * 79)[1]
            self.assertNotIn("<Type Answer Here>", scored, "a blank placeholder is left in the scored section")
            self.assertEqual(sorted(re.findall(r"^ANSWER: (\S+)$", scored, re.M)), ["zua", "zub"])
        finally:
            for u in ("zua", "zub"):
                subprocess.run(["userdel", u], capture_output=True)
            subprocess.run(["groupdel", "zeta"], capture_output=True)

    # F-LIN-FQSPACE (fixed, tests/FINDINGS.md): an unquoted path with a space in it is found.
    def test_a_path_with_a_space_in_an_unquoted_question(self):
        p = self.evidence("My Report.dat", b"spaces")
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {p} ?")
        run(q)
        self.assertIn(hashlib.sha256(b"spaces").hexdigest(), read(q))

    def test_unicode_in_the_question_and_the_path(self):
        p = self.evidence("caf\u00e9-\u4e2d.dat", b"uni")
        q = question_file(self.d, 1, f"What is the SHA-256 hash of {p} ?")
        run(q)
        self.assertIn(hashlib.sha256(b"uni").hexdigest(), read(q))


if __name__ == "__main__":
    unittest.main()
