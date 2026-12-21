import os
import time
from pathlib import Path

import pytest

from shorline.rust_ast import MAX_NESTING_DEPTH, SIZE_CAP_BYTES, RustAstError, parse_rust_source, scan_rust_tree


def test_lexer_ignores_comments_strings_raw_strings_and_char_literals():
    source = '''fn real() {
    let text = "fn hidden_string() { hidden(); }";
    let raw = r#"fn hidden_raw() { hidden_raw_call(); }"#;
    let byte_raw = br##"fn hidden_byte_raw() { hidden_byte_call(); }"##;
    let ch = '{';
    // fn hidden_line() {}
    /* outer { fn hidden_outer() {} }
       /* nested { fn hidden_nested() {} } */
       still comment { fn hidden_comment() {} }
    */
    visible();
}
fn after() {
    close_helper();
}
'''

    parsed = parse_rust_source(source, "src/lib.rs")

    assert [function.name for function in parsed.functions] == ["real", "after"]
    real = parsed.functions[0]
    assert [call.name for call in real.calls] == ["visible"]
    assert real.calls[0].line == 11
    assert parsed.functions[1].calls[0].name == "close_helper"


def test_struct_fields_and_derives_are_extracted_with_positions():
    source = '''#[derive(Serialize, Deserialize)]
pub struct SignedMessage {
    pub payload: Vec<u8>,
    signature: Vec<u8>,
    pub alg: Option<String>,
}
'''

    parsed = parse_rust_source(source, "src/model.rs")

    assert len(parsed.structs) == 1
    struct = parsed.structs[0]
    assert struct.name == "SignedMessage"
    assert struct.path == "src/model.rs"
    assert struct.line == 2
    assert struct.fields == ["payload", "signature", "alg"]
    assert struct.derives == ["Serialize", "Deserialize"]


def test_impl_methods_params_bodies_end_lines_and_call_shapes_are_extracted():
    source = '''impl Foo {
    pub fn method(&self, msg: SignedMessage) -> bool {
        self.helper();
        encrypt::seal(&msg.payload);
        local(msg.payload);
        true
    }

    fn helper(&mut self) {
        validate();
    }
}

impl<T> Boxed<T> {
    fn generic_method(&self) {}
}

impl<T> Inspect for Boxed<T> {
    fn trait_method(&self) {}
}

fn free(input: &[u8], count: usize) {
    inspect(input, count);
}
'''

    parsed = parse_rust_source(source, "src/impls.rs")
    method = next(function for function in parsed.functions if function.name == "method")

    assert method.impl_type == "Foo"
    assert method.path == "src/impls.rs"
    assert method.line == 2
    assert method.end_line == 7
    assert method.params == [("self", "Self"), ("msg", "SignedMessage")]
    assert "encrypt::seal" in method.body_text

    calls = {(call.name, call.receiver): call for call in method.calls}
    assert calls[("helper", "self")].call_path == "self.helper"
    assert calls[("helper", "self")].path == "src/impls.rs"
    assert calls[("helper", "self")].line == 3
    assert calls[("seal", None)].call_path == "encrypt::seal"
    assert calls[("local", None)].call_path == "local"

    helper = next(function for function in parsed.functions if function.name == "helper")
    assert helper.impl_type == "Foo"
    assert helper.params == [("self", "Self")]
    assert next(function for function in parsed.functions if function.name == "generic_method").impl_type == "Boxed"
    assert next(function for function in parsed.functions if function.name == "trait_method").impl_type == "Boxed"
    free = next(function for function in parsed.functions if function.name == "free")
    assert free.impl_type is None
    assert free.params == [("input", "&[u8]"), ("count", "usize")]


def test_lifetimes_do_not_confuse_char_literal_masking():
    source = '''impl<T> Msg<T>
where
    T: Clone,
{
    pub async fn verify<'a>(&'a self, bytes: &'a [u8]) -> Result<bool, Error> {
        identity::verify::<Ed25519>(bytes)?;
        Ok(true)
    }
}
'''

    parsed = parse_rust_source(source, "src/identity.rs")

    assert len(parsed.functions) == 1
    function = parsed.functions[0]
    assert function.name == "verify"
    assert function.impl_type == "Msg"
    assert function.params == [("self", "Self"), ("bytes", "&'a [u8]")]
    assert function.calls[0].call_path == "identity::verify"


def test_pub_use_reexports_include_simple_braced_and_aliased_targets():
    source = '''pub use identity::verify;
pub use encryption::seal as encrypt_seal;
pub use nested::{
    alpha,
    beta as bee,
};
'''

    parsed = parse_rust_source(source, "src/lib.rs")

    assert [(item.alias, item.target, item.line) for item in parsed.reexports] == [
        ("verify", "identity::verify", 1),
        ("encrypt_seal", "encryption::seal", 2),
        ("alpha", "nested::alpha", 4),
        ("bee", "nested::beta", 5),
    ]
    assert all(item.path == "src/lib.rs" for item in parsed.reexports)


def test_use_imports_include_aliased_and_braced_targets():
    source = 'use crate::encrypt::seal as encrypt_seal;\nuse nested::{\n    alpha,\n    beta as bee,\n};\n'

    parsed = parse_rust_source(source, "src/lib.rs")

    assert [(item.alias, item.target, item.line) for item in parsed.imports] == [
        ("encrypt_seal", "crate::encrypt::seal", 1),
        ("alpha", "nested::alpha", 3),
        ("bee", "nested::beta", 4),
    ]


def test_deeply_nested_functions_are_bounded():
    depth = 12
    source = "fn outer() {" + "".join(f"fn nested{index}() {{" for index in range(depth)) + "}" * (depth + 1)

    parsed = parse_rust_source(source, "src/nested.rs")

    assert [function.name for function in parsed.functions] == ["outer", "nested0", "nested1", "nested2"]


def test_cfg_test_items_and_modules_are_excluded():
    source = '''#[cfg(test)]
mod tests {
    struct Hidden {
        signature: Vec<u8>,
    }

    fn hidden() {
        hidden_call();
    }

    pub use hidden::thing;
}

#[cfg(test)]
fn hidden_function() {
    hidden_call();
}

struct Visible {
    payload: Vec<u8>,
}

fn visible() {
    visible_call();
}
'''

    parsed = parse_rust_source(source, "src/lib.rs")

    assert [struct.name for struct in parsed.structs] == ["Visible"]
    assert [function.name for function in parsed.functions] == ["visible"]
    assert parsed.reexports == []


def test_scan_tree_is_deterministic_and_enforces_file_boundaries(tmp_path):
    scan = tmp_path / "scan"
    scan.mkdir()
    (scan / "z.rs").write_text("fn zed() {}\n", encoding="utf-8")
    subdir = scan / "sub"
    subdir.mkdir()
    (subdir / "b.rs").write_text("fn bee() {}\n", encoding="utf-8")
    (subdir / "a.rs").write_text("fn ay() {}\n", encoding="utf-8")
    (scan / "ignored.txt").write_text("fn ignored() {}\n", encoding="utf-8")
    (scan / "oversize.rs").write_bytes(b"//" + b"x" * SIZE_CAP_BYTES)
    testdir = scan / "tests"
    testdir.mkdir()
    (testdir / "test_only.rs").write_text("fn test_only() {}\n", encoding="utf-8")
    os.mkfifo(scan / "pipe.rs")

    outside = tmp_path / "outside.rs"
    outside.write_text("fn escaped() {}\n", encoding="utf-8")
    (scan / "linked.rs").symlink_to(outside)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    (outside_dir / "escaped.rs").write_text("fn escaped_dir() {}\n", encoding="utf-8")
    (scan / "linked-dir").symlink_to(outside_dir, target_is_directory=True)

    first = scan_rust_tree(scan)
    second = scan_rust_tree(scan)

    assert [item.path for item in first] == ["sub/a.rs", "sub/b.rs", "z.rs"]
    assert [item.path for item in second] == [item.path for item in first]
    assert all("escaped" not in function.name for item in first for function in item.functions)
    assert all("test_only" not in function.name for item in first for function in item.functions)


def test_scan_tree_fails_closed_when_directory_traversal_fails(monkeypatch, tmp_path):
    def fail_walk(*args, **kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr(os, "walk", fail_walk)

    with pytest.raises(RustAstError, match="cannot discover Rust files"):
        scan_rust_tree(tmp_path)


def test_inline_modules_contribute_to_function_module_paths():
    parsed = parse_rust_source(
        'pub mod crypto {\n'
        '    pub fn seal() {}\n'
        '    mod inner {\n'
        '        pub fn open() {}\n'
        '    }\n'
        '}\n',
        'src/lib.rs',
    )

    assert [(function.name, function.module) for function in parsed.functions] == [
        ("seal", "crypto"),
        ("open", "crypto::inner"),
    ]


def test_function_scoped_use_records_inner_block_scope():
    parsed = parse_rust_source(
        'pub fn caller() {\n'
        '    {\n'
        '        use inner::seal;\n'
        '        seal();\n'
        '    }\n'
        '}\n',
        'src/lib.rs',
    )

    assert len(parsed.imports) == 1
    binding = parsed.imports[0]
    assert binding.scope_start_line == 2
    assert binding.scope_end_line == 5


def test_scan_rust_tree_uses_manifest_lib_and_package_names(tmp_path):
    renamed = tmp_path / "renamed-dir"
    (renamed / "src").mkdir(parents=True)
    (renamed / "Cargo.toml").write_text(
        '[package]\nname = "package-name"\nversion = "0.1.0"\n[lib]\nname = "renamed_lib"\n',
        encoding="utf-8",
    )
    (renamed / "src" / "lib.rs").write_text("pub fn entry() {}\n", encoding="utf-8")
    package = tmp_path / "package-dir"
    (package / "src").mkdir(parents=True)
    (package / "Cargo.toml").write_text(
        '[package]\nname = "hyphenated-package"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    (package / "src" / "lib.rs").write_text("pub fn entry() {}\n", encoding="utf-8")

    files = scan_rust_tree(tmp_path)

    assert {item.path: item.crate for item in files} == {
        "renamed-dir/src/lib.rs": "renamed_lib",
        "package-dir/src/lib.rs": "hyphenated_package",
    }


def test_invalid_utf8_regular_rust_file_fails_closed(tmp_path):
    (tmp_path / "src").mkdir()
    target = tmp_path / "src" / "lib.rs"
    target.write_bytes(b"pub fn entry() {\xff}\n")

    with pytest.raises(RustAstError, match="invalid UTF-8"):
        scan_rust_tree(tmp_path)


def test_nested_use_trees_are_expanded():
    parsed = parse_rust_source(
        'use crate::crypto::{\n'
        '    encrypt::{seal, open},\n'
        '    encode,\n'
        '};\n',
        'src/lib.rs',
    )

    assert [(item.alias, item.target) for item in parsed.imports] == [
        ("seal", "crate::crypto::encrypt::seal"),
        ("open", "crate::crypto::encrypt::open"),
        ("encode", "crate::crypto::encode"),
    ]


def test_read_rust_file_rejects_open_time_symlink_replacement(tmp_path):
    from shorline.rust_ast import _read_rust_file

    outside = tmp_path / "outside.rs"
    outside.write_text("fn outside() {}\n", encoding="utf-8")
    link = tmp_path / "linked.rs"
    link.symlink_to(outside)

    with pytest.raises(RustAstError):
        _read_rust_file(link, "linked.rs")


def test_macro_definitions_and_invocations_do_not_create_concrete_items():
    parsed = parse_rust_source(
        'macro_rules! define_crypto {\n'
        '    () => {\n'
        '        pub fn generated() {}\n'
        '        pub struct Generated {\n'
        '            signature: Vec<u8>,\n'
        '        }\n'
        '        use hidden::path;\n'
        '    };\n'
        '}\n'
        'define_crypto! {\n'
        '    fn invocation_hidden() {}\n'
        '}\n'
        'pub fn visible() {\n'
        '    foo!(fn parenthesized_hidden() {});\n'
        '    foo!(hidden_call());\n'
        '    use real::path;\n'
        '    real::path();\n'
        '}\n',
        'src/lib.rs',
    )

    assert [function.name for function in parsed.functions] == ["visible"]
    assert parsed.structs == []
    assert [(item.alias, item.target) for item in parsed.imports] == [("path", "real::path")]
    assert [call.call_path for call in parsed.functions[0].calls] == ["real::path"]


def test_many_block_scoped_uses_parse_without_quadratic_scope_lookup():
    count = 20_000
    source = "".join(f"fn f{index}() {{\n    use a::b{index};\n}}\n" for index in range(count))

    started = time.perf_counter()
    parsed = parse_rust_source(source, "src/lib.rs")
    elapsed = time.perf_counter() - started

    assert len(parsed.imports) == count
    last = parsed.imports[-1]
    assert (last.alias, last.scope_start_line, last.scope_end_line) == (f"b{count - 1}", 3 * count - 2, 3 * count)
    assert elapsed < 10, f"parsing {count} block-scoped imports took {elapsed:.1f}s"


def test_many_inline_modules_parse_without_quadratic_module_lookup():
    count = 20_000
    source = "".join(f"mod m{index} {{ fn f{index}() {{}} }}\n" for index in range(count))

    started = time.perf_counter()
    parsed = parse_rust_source(source, "src/lib.rs")
    elapsed = time.perf_counter() - started

    assert len(parsed.functions) == count
    assert parsed.functions[-1].module == f"m{count - 1}"
    assert elapsed < 10, f"parsing {count} inline modules took {elapsed:.1f}s"


def test_inline_module_nesting_within_cap_keeps_full_module_path():
    depth = MAX_NESTING_DEPTH
    source = "".join(f"mod m{index} {{\nfn f{index}() {{}}\n" for index in range(depth)) + "}\n" * depth

    parsed = parse_rust_source(source, "src/lib.rs")

    assert parsed.functions[-1].module == "::".join(f"m{index}" for index in range(depth))
    assert parsed.functions[0].module == "m0"


def test_inline_module_nesting_beyond_cap_fails_closed():
    depth = MAX_NESTING_DEPTH + 1
    source = "".join(f"mod m{index} {{\nfn f{index}() {{}}\n" for index in range(depth)) + "}\n" * depth

    with pytest.raises(RustAstError, match="inline module nesting"):
        parse_rust_source(source, "src/lib.rs")


def test_cfg_test_item_boundary_ignores_semicolon_inside_parameter_type():
    from shorline.test_scope import test_line_ranges

    source = (
        "#[cfg(test)]\n"
        "fn helper(key: [u8; 32], pair: (u8, [u8; 4])) {\n"
        "    seal(key);\n"
        "}\n"
        "pub fn production() {}\n"
    )

    assert test_line_ranges(source) == [(1, 4)]
    assert [item.name for item in parse_rust_source(source, "src/lib.rs").functions] == ["production"]


@pytest.mark.parametrize("shape", [
    "impl ",
    "struct A ",
    "fn a() ",
    "#[derive(Serialize)] struct A ",
    "impl X { fn f() {} }\n",
])
def test_repeated_item_tokens_parse_in_linear_time(shape):
    text = shape * (200_000 // len(shape))

    started = time.perf_counter()
    parse_rust_source(text, "src/lib.rs")

    assert time.perf_counter() - started < 3.0


def test_functions_after_deeply_nested_impls_parse_in_linear_time():
    count = 6000
    text = "impl X {\n" * count + "}\n" * count + "fn f() {}\n" * count

    started = time.perf_counter()
    rust_file = parse_rust_source(text, "src/lib.rs")

    assert time.perf_counter() - started < 3.0
    assert {item.impl_type for item in rust_file.functions} == {None}


def test_function_takes_innermost_enclosing_impl_type():
    rust_file = parse_rust_source(
        "impl Outer {\n"
        "    fn a() {}\n"
        "    fn inner_scope() {\n"
        "        impl Inner {\n"
        "            fn b() {}\n"
        "        }\n"
        "    }\n"
        "    fn c() {}\n"
        "}\n"
        "fn d() {}\n",
        "src/lib.rs",
    )

    assert [(item.name, item.impl_type) for item in rust_file.functions] == [
        ("a", "Outer"), ("inner_scope", "Outer"), ("b", "Inner"), ("c", "Outer"), ("d", None),
    ]


def test_scan_rust_tree_skips_excluded_paths_before_parsing(tmp_path):
    deep = tmp_path / "vendor_src" / "deep.rs"
    deep.parent.mkdir()
    deep.write_text("mod a {\n" * 300 + "}\n" * 300)
    (tmp_path / "lib.rs").write_text("fn ok() {}\n")

    with pytest.raises(RustAstError):
        scan_rust_tree(tmp_path)

    files = scan_rust_tree(tmp_path, excluded=lambda path: path.startswith("vendor_src/"))

    assert [item.path for item in files] == ["lib.rs"]


def test_function_generics_are_parsed_with_bounds_lifetimes_and_impl_generics():
    source = '''fn canonical<T: Serialize>(v: &T) -> Vec<u8> { Vec::new() }

fn f<'a, T>(x: &'a T) {}

impl<S> Holder<S> {
    fn keep(&self, s: &S) {}
}

impl<T> Boxed<T> {
    fn generic_method(&self) {}
}
'''

    parsed = parse_rust_source(source, "src/generics.rs")
    functions = {function.name: function for function in parsed.functions}

    assert functions["canonical"].generics == ("T",)
    assert functions["f"].generics == ("T",)
    assert functions["keep"].generics == ("S",)
    assert functions["generic_method"].generics == ("T",)
