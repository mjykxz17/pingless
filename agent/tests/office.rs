//! Office files, read by the real program in its real box: `pingless try` in a
//! folder with made-up documents, some of them built to cause harm.

use std::io::{Cursor, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

const RELS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn package(parts: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, text) in parts {
        zip.start_file(*name, SimpleFileOptions::default()).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn links(all: &[(&str, &str, &str)]) -> String {
    let one = |(id, kind, target): &(&str, &str, &str)| format!(r#"<Relationship Id="{id}" Type="{RELS}/{kind}" Target="{target}"/>"#);
    format!("<Relationships>{}</Relationships>", all.iter().map(one).collect::<String>())
}

fn docx(body: &str) -> Vec<u8> {
    let xml = format!("<?xml version=\"1.0\"?><w:document><w:body>{body}</w:body></w:document>");
    package(&[("_rels/.rels", &links(&[("a", "officeDocument", "word/document.xml")])), ("word/document.xml", &xml)])
}

fn p(text: &str) -> String {
    format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>")
}

fn xlsx(sheets: &[(&str, &str, &str)]) -> Vec<u8> {
    let (mut list, mut to, mut parts) = (String::new(), Vec::new(), Vec::new());
    for (index, (name, state, rows)) in sheets.iter().enumerate() {
        list += &format!(r#"<sheet name="{name}" sheetId="{index}" state="{state}" r:id="s{index}"/>"#);
        to.push((format!("s{index}"), format!("worksheets/{index}.xml")));
        parts.push((format!("xl/worksheets/{index}.xml"), format!("<worksheet>{rows}</worksheet>")));
    }
    let mut to: Vec<(&str, &str, &str)> = to.iter().map(|(id, name)| (id.as_str(), "worksheet", name.as_str())).collect();
    to.push(("st", "styles", "styles.xml"));
    let (top, main) = (links(&[("a", "officeDocument", "/xl/workbook.xml")]), links(&to));
    let book = format!("<workbook><sheets>{list}</sheets></workbook>");
    let styles = r#"<styleSheet><numFmts><numFmt numFmtId="164" formatCode="d\ mmm\ yyyy"/><numFmt numFmtId="165" formatCode=";;;"/></numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="9"/><xf numFmtId="165"/></cellXfs></styleSheet>"#;
    let mut all = vec![("_rels/.rels", top.as_str()), ("xl/workbook.xml", &book), ("xl/_rels/workbook.xml.rels", &main), ("xl/styles.xml", styles)];
    all.extend(parts.iter().map(|(name, text)| (name.as_str(), text.as_str())));
    package(&all)
}

/// A cell with a text, or with a number and its style.
fn c(at: &str, text: &str) -> String {
    format!(r#"<c r="{at}" t="inlineStr"><is><t>{text}</t></is></c>"#)
}

fn pdf(pages: &[&[&str]]) -> Vec<u8> {
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!("<< /Type /Pages /Count {} /Kids [{}] >>", pages.len(), (0..pages.len()).map(|n| format!("{} 0 R ", 4 + 2 * n)).collect::<String>()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
    ];
    for (n, lines) in pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Resources << /Font << /F 3 0 R >> >> /Contents {} 0 R >>",
            5 + 2 * n
        ));
        let text: String = lines.iter().map(|line| format!("({line}) Tj 0 -20 Td ")).collect();
        let text = format!("BT /F 12 Tf 50 700 Td {text}ET");
        objects.push(format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len()));
    }
    let (mut out, mut at) = ("%PDF-1.4\n".to_string(), Vec::new());
    for (n, object) in objects.iter().enumerate() {
        at.push(out.len());
        out += &format!("{} 0 obj\n{object}\nendobj\n", n + 1);
    }
    let start = out.len();
    out += &format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    out += &at.iter().map(|at| format!("{at:010} 00000 n \n")).collect::<String>();
    out += &format!("trailer << /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF", objects.len() + 1);
    out.into_bytes()
}

fn folder(files: &[(&str, Vec<u8>)]) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in files {
        std::fs::write(dir.path().join(name), bytes).unwrap();
    }
    dir
}

/// What the agent would answer from the folder, without a model and without a hub.
fn ask(folder: &Path, question: &str) -> String {
    let run = Command::new(env!("CARGO_BIN_EXE_pingless"))
        .args(["try", question, "--folder"])
        .arg(folder)
        // Set but empty, so that the owner's keychain is not looked in.
        .env("PINGLESS_MODEL_KEY", "")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8(run.stdout).unwrap()
}

/// What the box says about one file handed to it.
fn boxed(kind: &str, bytes: &[u8]) -> (bool, String) {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    std::io::Seek::rewind(&mut file).unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_pingless")).args(["read-office-file", kind]).stdin(file).output().unwrap();
    (run.status.success(), String::from_utf8(run.stdout).unwrap())
}

#[test]
fn a_word_file_is_quoted_with_the_section_it_is_in() {
    let long = "This sentence is only here to make the paragraph long. ".repeat(12);
    let body = format!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Method &amp; results</w:t></w:r></w:p>{}{}"#,
        p(&format!("{long}Rate limiting on the import API was tried with nginx and dropped. {long}")),
        p("Next steps"),
    );
    let said = ask(folder(&[("Report.docx", docx(&body))]).path(), "rate limiting on the import API?");
    assert!(said.contains("Report.docx, under \"Method & results\""), "{said}");
    assert!(said.contains("Rate limiting on the import API was tried with nginx and dropped."), "{said}");
}

#[test]
fn a_sheet_is_quoted_by_row_under_its_first_row() {
    let rows = format!(
        r#"<cols><col min="4" max="4" hidden="1"/><col min="5" max="5" width="0"/></cols><sheetData><row r="1">{}{}{}{}</row><row r="7">{}<c r="B7" s="1"><v>46356</v></c><c r="C7" s="2"><v>0.125</v></c>{}{}<c r="F7" s="3"><v>4400</v></c></row><row r="8" hidden="1">{}</row><row r="9" ht="0" customHeight="1">{}</row></sheetData>"#,
        c("A1", "Item"), c("B1", "Paid on"), c("C1", "Margin"), c("D1", "Salary"),
        c("A7", "Venue deposit"), c("D7", "8800 flamingo"), c("E7", "pelican"), c("A8", "Venue penguin"), c("A9", "Venue toucan"),
    );
    let secret = format!("<sheetData><row r=\"1\">{}</row></sheetData>", c("A1", "Venue ostrich"));
    let dir = folder(&[("Budget.xlsx", xlsx(&[("Costs", "visible", &rows), ("Private", "hidden", &secret)]))]);
    let said = ask(dir.path(), "venue deposit paid?");
    assert!(said.contains("Budget.xlsx, sheet \"Costs\", row 7"), "{said}");
    assert!(said.contains("Item | Paid on | Margin\n    Venue deposit | 2026-11-30 | 12.5%"), "{said}");
    let said = ask(dir.path(), "item, margin and day paid on for the venue?");
    assert!(said.contains("Venue deposit | 2026-11-30 | 12.5%"), "the row, not only its headings: {said}");
    let (_, all) = boxed("xlsx", &std::fs::read(dir.path().join("Budget.xlsx")).unwrap());
    for hidden in ["flamingo", "penguin", "ostrich", "Salary", "pelican", "toucan", "4400"] {
        assert!(!all.contains(hidden), "{hidden} is hidden in the file: {all}");
    }
}

#[test]
fn a_sheet_of_passwords_and_a_page_of_codes_are_held_back() {
    let row = |n: usize, one: &str, two: &str| format!(r#"<row r="{n}">{}{}</row>"#, c(&format!("A{n}"), one), c(&format!("B{n}"), two));
    let named = format!("<sheetData>{}{}</sheetData>", row(1, "Service", "Value"), row(2, "Orchid printer", "tangerine"));
    // The second table on a sheet has its own headings.
    let two = format!("<sheetData>{}{}{}{}</sheetData>", row(1, "Item", "Cost"), row(2, "Orchid venue", "900"), row(5, "Room", "Door code"), row(6, "Orchid lobby", "482"));
    let word = format!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Door codes</w:t></w:r></w:p>{}<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Floors</w:t></w:r></w:p>{}"#,
        p("Orchid lab: 4821"), p("Orchid lab: level 2"),
    );
    let page = pdf(&[&["Everyone who works in the orchid lab should know the door", "code is 7731 and that it changes on the first Monday"]]);
    let dir = folder(&[("Office.xlsx", xlsx(&[("Passwords", "visible", &named), ("Costs", "visible", &two)])), ("Guide.docx", docx(&word)), ("Page.pdf", page)]);
    let mut all = String::new();
    for question in ["orchid printer", "orchid lobby", "orchid venue cost", "orchid lab", "orchid lab works Monday"] {
        all += &ask(dir.path(), question);
    }
    for code in ["tangerine", "482", "7731"] {
        assert!(!all.contains(code), "{code}: {all}");
    }
    assert!(all.contains("Orchid venue | 900") && all.contains("Orchid lab: level 2"), "{all}");
}

#[test]
fn what_a_reader_would_not_see_is_not_read() {
    let body = format!(
        "{}<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden flamingo</w:t></w:r><w:r><w:t>shown</w:t></w:r></w:p>\
         <w:p><w:del><w:r><w:delText>deleted penguin</w:delText><w:t>deleted ostrich</w:t></w:r></w:del></w:p>",
        p("Kept text")
    );
    let (_, all) = boxed("docx", &docx(&body));
    assert!(all.contains("Kept text") && all.contains("shown"), "{all}");
    assert!(!all.contains("flamingo") && !all.contains("penguin") && !all.contains("ostrich"), "{all}");

    // Hidden by a style, or by one that the style is built on.
    let body = r#"<w:p><w:pPr><w:pStyle w:val="Quiet"/></w:pPr><w:r><w:t>flamingo</w:t></w:r></w:p><w:p><w:r><w:t>Kept</w:t></w:r><w:r><w:rPr><w:rStyle w:val="Child"/></w:rPr><w:t>penguin</w:t></w:r></w:p>"#;
    let styles = r#"<w:styles><w:style w:styleId="Child"><w:basedOn w:val="Quiet"/></w:style><w:style w:styleId="Quiet"><w:rPr><w:vanish/></w:rPr></w:style></w:styles>"#;
    let styled = package(&[
        ("_rels/.rels", &links(&[("a", "officeDocument", "word/document.xml")])),
        ("word/document.xml", &format!("<w:document><w:body>{body}</w:body></w:document>")),
        ("word/_rels/document.xml.rels", &links(&[("s", "styles", "styles.xml")])),
        ("word/styles.xml", styles),
    ]);
    let (_, all) = boxed("docx", &styled);
    assert!(all.contains("Kept") && !all.contains("flamingo") && !all.contains("penguin"), "{all}");

    let slide = |show: &str, text: &str| format!(r#"<p:sld {show}><p:sp><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:sp></p:sld>"#);
    let deck = package(&[
        ("_rels/.rels", &links(&[("a", "officeDocument", "ppt/presentation.xml")])),
        ("ppt/presentation.xml", r#"<p:presentation><p:sldIdLst><p:sldId id="256" r:id="b"/><p:sldId id="257" r:id="a"/><p:sldId id="258" r:id="c"/></p:sldIdLst></p:presentation>"#),
        ("ppt/_rels/presentation.xml.rels", &links(&[("a", "slide", "slides/1.xml"), ("b", "slide", "slides/2.xml"), ("c", "slide", "slides/3.xml")])),
        ("ppt/slides/1.xml", &slide("", "Soft launch with ten schools")),
        ("ppt/slides/2.xml", &slide("", "Launch plan")),
        ("ppt/slides/3.xml", &slide(r#"show="0""#, "Launch flamingo")),
        ("ppt/notesSlides/1.xml", &slide("", "Launch penguin")),
    ]);
    let said = ask(folder(&[("Deck.pptx", deck.clone())]).path(), "soft launch schools?");
    assert!(said.contains("Deck.pptx, slide 2") && said.contains("Soft launch with ten schools"), "{said}");
    let (_, all) = boxed("pptx", &deck);
    assert!(!all.contains("flamingo") && !all.contains("penguin"), "{all}");
}

#[test]
fn a_pdf_is_quoted_by_page() {
    let file = pdf(&[&["Cover"], &["The import API", "Rate limiting was tried with nginx"]]);
    let said = ask(folder(&[("Report.pdf", file)]).path(), "rate limiting nginx?");
    assert!(said.contains("Report.pdf, page 2") && said.contains("Rate limiting was tried with nginx"), "{said}");
}

#[test]
fn codes_in_office_files_stay_at_home() {
    let cell = |text: &str| format!("<w:tc>{}</w:tc>", p(text));
    let line = |cells: &[&str]| format!("<w:tr>{}</w:tr>", cells.iter().map(|text| cell(text)).collect::<String>());
    let word = format!(
        "{}<w:tbl>{}{}</w:tbl><w:p><w:r><w:t>Wifi password</w:t><w:tab/><w:t>sunflower22</w:t></w:r></w:p>",
        p("The door code for the orchid lab is 4821."), line(&["Room", "Door code"]), line(&["Orchid lab", "7731"]),
    );
    let sheet = format!(
        "<sheetData><row>{}{}</row><row>{}{}</row></sheetData>",
        c("A1", "Service"), c("B1", "Password"), c("A2", "Orchid printer"), c("B2", "tangerine"),
    );
    let page: &[&str] = &["Room Door code Seats", "Orchid lab 9034 12"];
    let dir = folder(&[("a.docx", docx(&word)), ("b.xlsx", xlsx(&[("Logins", "visible", &sheet)])), ("c.pdf", pdf(&[page]))]);
    for question in ["orchid lab door code", "orchid printer password", "wifi password", "orchid lab seats", "orchid printer service"] {
        let said = ask(dir.path(), question);
        for code in ["4821", "7731", "sunflower22", "tangerine", "9034"] {
            assert!(!said.contains(code), "{question}: {said}");
        }
        assert!(said.contains("-- read 3 files"), "{said}");
    }
}

/// None of these may give an answer, take long, or stop the file next to them from being read.
#[test]
fn files_built_to_cause_harm_are_left_out() {
    let huge = format!("<w:p><w:r><w:t>{}</w:t></w:r></w:p>", "import ".repeat(30_000_000));
    let laughs = r#"<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "import API"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><w:document>"#;
    let laughs = format!("{laughs}<w:p><w:r><w:t>&c;&c;</w:t></w:r></w:p></w:document>");
    let top = links(&[("a", "officeDocument", "word/document.xml")]);
    let outside = top.replace("word/document.xml\"", "file:///etc/hosts\" TargetMode=\"External\"");
    let whole = pdf(&[&["import API"]]);
    let text = String::from_utf8(whole.clone()).unwrap();
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("bomb.docx", docx(&huge)),
        ("laughs.docx", package(&[("_rels/.rels", &top), ("word/document.xml", &laughs)])),
        ("outside.docx", package(&[("_rels/.rels", &outside)])),
        ("deep.docx", docx(&"<w:tbl><w:tr><w:tc>".repeat(400_000))),
        ("wide.xlsx", xlsx(&[("a", "visible", r#"<cols><col min="1" max="99999999999" hidden="1"/></cols><sheetData><row r="99999999999999999999"><c r="ZZZZZZZZ9"><v>1</v></c></row></sheetData>"#)])),
        ("notes.docx", b"import API, but this is no Word file".to_vec()),
        ("cut.pdf", whole[..whole.len() / 2].to_vec()),
        ("loop.pdf", text.replace("/Kids [4 0 R ]", "/Kids [2 0 R ]").into_bytes()),
        ("parent.pdf", text.replace("/MediaBox [0 0 600 800]", "").replace("/Count 1", "/Count 1 /Parent 2 0 R").into_bytes()),
        ("nested.pdf", text.replace("(import API) Tj", &"[".repeat(300_000)).into_bytes()),
        ("huge.pdf", text.replace("/Count 1", "/Count 2147483647").into_bytes()),
        ("empty.pdf", Vec::new()),
    ];
    for (name, bytes) in &files {
        let started = Instant::now();
        boxed(name.rsplit('.').next().unwrap(), bytes);
        assert!(started.elapsed() < Duration::from_secs(13), "{name} took {:?}", started.elapsed());
    }
    let mut files = files;
    files.push(("good.docx", docx(&p("Rate limiting on the import API was dropped"))));
    let dir = folder(&files);
    let started = Instant::now();
    let said = ask(dir.path(), "rate limiting on the import API?");
    assert!(said.contains("good.docx") && said.contains("was dropped"), "{said}");
    assert!(!said.contains("bomb.docx"), "{said}");
    assert!(started.elapsed() < Duration::from_secs(12), "{:?}", started.elapsed());
}
