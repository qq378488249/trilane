"""dict_gen_proto 原型测试：不依赖 Docker、不动生产代码。

跑法：

    python -m pytest deploy/tests/test_dict_gen_proto.py -q

"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import dict_gen_proto as dg  # noqa: E402


class _Tmp:
    def __enter__(self):
        self._tmp = tempfile.TemporaryDirectory()
        return Path(self._tmp.name)

    def __exit__(self, *exc):
        self._tmp.cleanup()


class ExtractTokensTest(unittest.TestCase):
    def test_c_string_literals_and_hex(self) -> None:
        text = r'''
        static const char MAGIC[] = "\x89PNG\r\n\x1a\n";
        #define VERSION "1.0"
        #define FLAGS 0xDEADBEEF
        if (memcmp(buf, "YYYY", 4) == 0) { }
        char c = 'Z';
        '''
        toks = dg.extract_tokens(text, "foo.c")
        self.assertIn(b"\x89PNG\r\n\x1a\n", toks)
        self.assertIn(b"1.0", toks)
        self.assertIn(b"\xde\xad\xbe\xef", toks)
        self.assertIn(b"YYYY", toks)
        # 单字符不进字典（< MIN_DICT_TOKEN_BYTES）。
        self.assertNotIn(b"Z", toks)

    def test_noise_filtered(self) -> None:
        text = '''
        int main(void) { return 0; }
        #include <stdio.h>
        const char *x = " ";
        '''
        toks = dg.extract_tokens(text, "foo.c")
        self.assertNotIn(b" ", toks)
        self.assertNotIn(b"return", toks)
        self.assertNotIn(b"include", toks)

    def test_go_raw_strings(self) -> None:
        text = 'const magic = `GIF89a`'
        toks = dg.extract_tokens(text, "foo.go")
        self.assertIn(b"GIF89a", toks)

    def test_python_bytes_and_str(self) -> None:
        text = 'MAGIC = b"\x89PNG"\nNAME = "wave"'
        toks = dg.extract_tokens(text, "foo.py")
        self.assertIn(b"\x89PNG", toks)
        self.assertIn(b"wave", toks)

    def test_define_decimal(self) -> None:
        text = '#define PORT 8080'
        toks = dg.extract_tokens(text, "foo.c")
        self.assertIn(b"\x1f\x90", toks)  # 8080 = 0x1F90

    def test_priority_call_args(self) -> None:
        text = '''
        if (strcmp(buf, "BEGIN") == 0) { }
        if (memcmp(data, "\x01\x02", 2) == 0) { }
        '''
        toks = dg._find_priority_string_args(text)
        self.assertIn(b"BEGIN", toks)
        self.assertIn(b"\x01\x02", toks)


class GenerateForSourceTest(unittest.TestCase):
    def setUp(self):
        self._tmp_cm = _Tmp()
        self.tmp = self._tmp_cm.__enter__()

    def tearDown(self):
        self._tmp_cm.__exit__(None, None, None)

    def _write(self, rel, content):
        p = self.tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_generates_dict_and_seeds(self) -> None:
        self._write(
            "parser.c",
            r'''
            #include <string.h>
            static const char MAGIC[] = "\x89PNG\r\n\x1a\n";
            if (memcmp(buf, "IHDR", 4) == 0) { return 1; }
            #define VERSION "1.0"
            ''',
        )
        res = dg.generate_for_source(self.tmp, self.tmp / "out", fuzzer_name="png_fuzzer")
        self.assertGreater(res.stats["files_scanned"], 0)
        self.assertGreater(res.stats["dict_entries"], 0)
        self.assertGreater(res.stats["seeds"], 0)

        dict_path = self.tmp / "out" / "png_fuzzer.dict"
        self.assertTrue(dict_path.is_file())
        text = dict_path.read_text(encoding="utf-8")
        # 每行是 "..." 或 \x.. 格式。
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            self.assertTrue(line.startswith('"') or line.startswith("\\x"), line)

        manifest = json.loads((self.tmp / "out" / "seeds_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(len(manifest["seeds"]), len(res.seeds))
        for entry in manifest["seeds"]:
            p = self.tmp / "out" / "seeds" / entry["file"]
            self.assertTrue(p.is_file())
            self.assertEqual(p.stat().st_size, entry["bytes"])

    def test_empty_source_yields_nothing(self) -> None:
        self._write("empty.c", "int main(void){return 0;}\n")
        res = dg.generate_for_source(self.tmp, self.tmp / "out", fuzzer_name="x")
        self.assertIsNone(res.dict_path)
        self.assertEqual(res.stats["dict_entries"], 0)
        self.assertEqual(res.stats["seeds"], 0)

    def test_caps_dict_entries_and_seeds(self) -> None:
        # 造很多不同字符串，确保条目被截断。
        lines = [f'const char *s{i} = "tok{i:04d}";\n' for i in range(500)]
        self._write("many.c", "".join(lines))
        res = dg.generate_for_source(self.tmp, self.tmp / "out", fuzzer_name="x")
        self.assertLessEqual(res.stats["dict_entries"], dg.MAX_DICT_ENTRIES)
        self.assertLessEqual(res.stats["seeds"], dg.MAX_SEEDS)


if __name__ == "__main__":
    unittest.main()
