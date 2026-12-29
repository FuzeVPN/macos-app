#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Writes the third-party notices of the Go engine (fuzeengine-NOTICES.txt).

tools/build-engine.sh runs it with the `go list -deps -json` output of each
architecture. For every linked package outside the engine module it:

- collects the licence and notice files from the package directory, and from
  the directory of each embedded file, up to the module root, so that a
  licence kept in a subdirectory (a vendored package) is printed too; it
  requires one at the module root;
- stops on a module under the GNU GPL or AGPL (unless review.json records the
  licence file that grants the other licence of a dual-licensed module, and
  the GNU texts are in that file's directory), on an LGPL other than version
  3, on a GPL text outside the directory of an LGPL text, and on an LGPL
  module that LICENSING.md does not name or that THIRD_PARTY_NOTICES.md does
  not name with its version;
- reads every comment and Go raw string of the linked Go, assembly, C and
  Objective-C files, standard library included, and the embedded text files,
  as written and as they read in a page (HTML entities decoded, tags and
  Markdown link targets removed). A copyright holder that neither the Go
  LICENSE nor a licence file of its module names must be reviewed for that
  module and file in review.json; the comment that names it is then printed,
  followed by the licence it refers to when that licence is not printed with
  the module. A template, a bracket of lower-case or placeholder words
  ("[yyyy] [name of copyright owner]", "<YEAR> <COPYRIGHT HOLDER>"), names
  nobody, but a name after it is read ("<year> Name"); a bracket of year
  words or years ("<year>", "{{.CurrentYear}}", "[2019-present]") reads as a
  year. A notice with no name after its year or sign gives the holder "(no
  holder after the year)", unless templates follow its year or sign and that
  year, if any, is a template (with the templates on the next line, no year
  of its line may be real). A comment, raw string or embedded file that
  names a GNU licence stops the build too, unless the mention is reviewed,
  its module is dual-licensed and the text names the licence that
  review.json records for it, with GNU licences of the module only, or its
  module is an LGPL version 3 module and it names only the LGPL and the GPL
  it supplements;
- stops on a comment, raw string or embedded file with a line that says it
  adapts code from another project ("adapted from", "ported from", "based
  on", "From <link>", a line that ends in "from:" and the like) and a link
  to another project within three lines of it, until a ported_code or
  provenance entry of review.json matches the file and lists the link in its
  sources: a source names a page, whatever its #fragment, or, ending in /*,
  every page under a project. A link is a URL, a domain path such as
  github.com/owner/repo (its host in lower case, or a forge's, so that a Go
  selector such as io.Reader/io.Writer is not one) or a git remote, outside
  the Go project, the module's own path (and, for a github.com module path,
  its owner/repo), licence texts and licence files (on a forge, in a file
  view); a link to ietf.org or rfc-editor.org (an RFC) counts only when the
  text says that code was copied. Adaptations stated further from their
  link, in another comment, or without one, are found by reading. It also
  stops on an embedded file that is not text, unless review.json records it
  (embedded_data);
- stops on linked .syso, Fortran and SWIG files, which it does not read, and
  on third-party C code that review.json does not list (cgo can include
  files that go list does not report);
- prints the licences of code that Go and linked modules adapt from other
  projects, as review.json lists them;
- with both architectures, warns about review entries, file patterns and
  sources that match nothing linked.

Standard library only: it runs with the system python3 of macOS (3.9).
"""

import argparse
import bisect
import html
import json
import os
import re
import sys

LICENCE_WORD = re.compile(r"(?:^|[._-])(?:licen[cs]es?|copying|notices?|patents|copyrights?|unlicen[cs]e)(?:[._-]|$)",
                          re.I)
SOURCE_SUFFIXES = (".go", ".s", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".m", ".mm",
                   ".f", ".py", ".sh", ".js", ".ts", ".rs", ".java")
COMMENTED_LISTS = ("GoFiles", "CgoFiles", "SFiles", "HFiles", "CFiles", "CXXFiles", "MFiles")
C_LISTS = ("CgoFiles", "CFiles", "CXXFiles", "MFiles")
UNREVIEWED_LISTS = ("FFiles", "SysoFiles", "SwigFiles", "SwigCXXFiles")
STD = "std"  # review.json key of the Go distribution

GNU_NAME = r"GNU\s+(?:(LESSER|LIBRARY|AFFERO)\s+)?GENERAL\s+PUBLIC\s+LICEN[CS]E"
# The title line of a GNU licence text, alone on its line.
GNU_HEADING = re.compile(
    r"(?im)^[ \t#*_/=-]*" + GNU_NAME
    + r"[*_]*(?:[ \t]*,?[ \t]*(?:v|version)[ \t]*(\d+(?:\.\d+)?)(?:[ \t]*,[ \t]*\d{1,2}[ \t]+\w+[ \t]+\d{4})?)?"
    + r"[ \t*_]*$")
NEXT_VERSION = re.compile(r"(?i)\s*version\s+(\d+(?:\.\d+)?)")  # used with match()
# The notice the FSF recommends ("under the terms of the GNU General Public
# License [version 2] as published by the Free Software Foundation").
GNU_NOTICE = re.compile(r"(?is)" + GNU_NAME + r"[\s,]*(?:\([^)]{0,20}\)[\s,]*)?"
                        r"(?:(?:v|version)\s*\d+(?:\.\d+)?[\s,]*)?(?:as\s+)?published\s+by\s+the\s+Free\s+Software\s+Foundation")
# "Licensed under the GNU ..." in a licence file. The MPL-2.0 text names the
# GNU licences as "Secondary Licenses" without this wording.
GNU_UNDER = re.compile(r"(?is)\bunder\s+(?:the\s+terms\s+of\s+)?(?:the\s+)?" + GNU_NAME)
# Any mention, including a second licence in a file with an SPDX identifier.
GNU_ANY = re.compile(r"(?is)" + GNU_NAME)
# Other names: "GNU Public License", "Lesser General Public License" without
# "GNU", "Affero GPL".
GNU_LOOSE = re.compile(r"(?is)(?<![A-Za-z])(?:GNU\s+(?:(LESSER|LIBRARY|AFFERO)\s+)?PUBLIC\s+LICEN[CS]E"
                       r"|(LESSER|LIBRARY|AFFERO)\s+GENERAL\s+PUBLIC\s+LICEN[CS]E(?![A-Za-z]))")
# The MPL-2.0 text names the GNU licences as its "Secondary Licenses" (1.12).
MPL_SECONDARY = re.compile(r'(?is)"Secondary\s+License"\s+means.*?(?=\n\s*1\.13\b|\.(?=\s|\Z)|\Z)')
# GPLv3 section 13 discusses combinations with the AGPL. The closing
# instructions suggest the LGPL for libraries. Neither grants a new licence.
GPL_REFERENCES = re.compile(
    r"(?i)13\.\s+Use\s+with\s+the\s+GNU\s+Affero\s+General\s+Public\s+License\."
    r"|licensed\s+under\s+version\s+3\s+of\s+the\s+GNU\s+Affero\s+General\s+Public\s+License"
    r"\s+into\s+a\s+single\s+combined\s+work"
    r"|special\s+requirements\s+of\s+the\s+GNU\s+Affero\s+General\s+Public\s+License,\s+section\s+13"
    r"|use\s+the\s+GNU\s+Lesser\s+General\s+Public\s+License\s+instead\s+of\s+this\s+License"
    r"|www\.gnu\.org/licenses/why-not-lgpl\.html")
NEAR_VERSION = re.compile(r"(?i)(?:v|version)\s*(\d+(?:\.\d+)?)")
# SPDX identifiers and short names: GPL-2.0-only, LGPLv3, AGPL-3.0, GNU GPL.
GNU_SHORT = re.compile(r"(?ai)(?<![A-Z0-9])(A|L|(?:LESSER|LIBRARY|AFFERO)\s+)?GPL"
                       r"(?:[ \t]*-?[ \t]*v?(?:ersion[ \t]*)?(\d+(?:\.\d+)?))?(?![A-Z])")
KINDS = {None: "gpl", "A": "agpl", "L": "lgpl", "LESSER": "lgpl", "LIBRARY": "lgpl", "AFFERO": "agpl"}

SIGN = r"(?:\(c\)|©)"
YEARS = r"(?:(?:" + SIGN + r"\s*)?\d{4}\+?(?:\s*[-–,]\s*(?:" + SIGN + r"\s*)?(?:\d{4}\+?|\d{2}|present))*[,.]?\s*)+"
# Where a notice starts: the word, or a sign followed by a year.
NOTICE_START = re.compile(r"(?i)(?<![A-Za-z])copyright\b|©(?=\s*\d{4})|(?<![A-Za-z])\(c\)(?=\s*\d{4})")
# In comments and embedded files, a sign before a name: "© Name" at the start
# of the comment text, "| (c) Name" or "- (c) Name" in a banner.
SIGN_NAME = re.compile(r"(?:©|\([cC]\))(?=[ \t]*[A-Z])")
AFTER_START = re.compile(r"(?is)\s*:?\s*((?:\(c\)|©)\s*)?(" + YEARS + r")?\s*((?:\(c\)|©)\s*)?"
                         r"(?:(?:by|of)\s+(?:the\s+(?=[A-Z]))?)?(.*)")
AFTER_START_HEAD = re.compile(AFTER_START.pattern[:-len("(.*)")])  # where group 4 of AFTER_START starts
# Licence prose that starts with "Copyright" ("Copyright notice", "COPYRIGHT
# HOLDERS"), not a notice without a year such as "Copyright The X Authors".
PROSE = re.compile(r"(?i)(notices?|holders?|owners?|laws?|and|or|statements?|licen[cs]es?|protection|act|"
                   r"office|information|on|of|to|in|for|is|are|may|shall|the\s+copyright|signs?|symbols?|headers?|"
                   r"agreements?|years?)\b")
# A name, with perhaps a co-holder and a year, and nothing else: a notice
# without a year when it does not start the comment ("Portions copyright Bar
# Inc.", "Inconsolata is copyright Raph Levien and Cyreal.").
NAME_WORDS = r"[A-Z][\w.&'-]*(?:\s+(?:(?:van|von|de|der|den|da|di|du|la|le|del|dos|bin|ibn)\s+)*[A-Z][\w.&'-]*)*"
NAME_ONLY = re.compile(NAME_WORDS + r"(?:,?\s+(?:and|&)\s+" + NAME_WORDS + r")?"
                       r"(?:\s+\d{4}|\s*$|\s*[.,;:(<]|\s+and\s+[a-z]|"
                       r"\s+(?:is|are|was|were|used|licensed|released|distributed|under|all)\b)")
# Licence prose after a holder.
# Alternatives that start with spaces start at the first of them, so that a
# long run of spaces is read once.
HOLDER_END = re.compile(
    r"(?i)(?:,|(?<!\s))\s*\b(?:released|licensed|distributed|available)\s+under\b"
    r"|\.\s+(?=(?:use|licensed|released|distributed|see|this|portions|some|mozilla|apache|mit|bsd|gnu|spdx|"
    r"for|redistribution|permission|based|originally|derived|modified|unless)\b)"
    r"|(?:\.|(?<!\s))\s+(?=\w+\s+copyright\b)|(?<![A-Za-z])(?=copyright\b)"
    r"|(?:[.,]|(?<!\s))\s*\ball\s+rights\s+reserved\b")
# Contact details and references, removed from a holder: <e-mail or URL>,
# (e-mail, URL or domain), (see the AUTHORS file), and bare URLs and e-mail
# addresses.
CONTACT = re.compile(r"(?i)<[^<>]*(?:@|://|\sat\s)[^<>]*>|\([^()]*(?:@|://|www\.)[^()]*\)|\(\s*see\b[^()]*\)"
                     r"|\(\s*[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}(?:/[^()\s]*)?\s*\)"
                     r"|\b(?:https?://|www\.)\S+|(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# A template, which names nobody: a bracket of lower-case words ("<name of
# author>", "[yyyy]", "[$date-of-document]"), or of placeholder words only
# ("<YEAR> <COPYRIGHT HOLDER>", "[Your Company Name]", "{{.Year}}").
PLACEHOLDERS = ("name", "fullname", "year", "yyyy", "owner", "author", "holder", "organization", "organisation",
                "company", "copyright", "date")
PLACEHOLDER_WORDS = (r"\.?(?i:(?:(?:your|the|of|insert|enter|full|here|s|(?:" + "|".join(PLACEHOLDERS)
                     + r")s?)(?![\w:-])[\s']*){1,20})")
TEMPLATE = re.compile(r"\s*[<\[{]+\s*(?:[a-z_$% \t-]{1,200}[>\]}]|" + PLACEHOLDER_WORDS + r"[>\]}])")
PLACEHOLDER_TAG = re.compile(r"<\s*" + PLACEHOLDER_WORDS + r">")
SPACES = re.compile(r"\s*")
WORD_SPACES = re.compile(r"\w*\s*")
YEAR_ITEM = re.compile(r"(?:\s*,\s*|\s+)(?:" + SIGN + r"\s*)?\d{4}(?:\s*[-–]\s*\d{2,4})?$")
AFTER_TEMPLATE = re.compile(r"[>\]}]*[\s,]*(?:by\s+)?")
CLOSING_TAG = re.compile(r"</([A-Za-z][\w:-]*)")
# A year that no template stands for (as_years() writes those as 0000).
REAL_YEAR = re.compile(r"(?<!\d)(?!0000)\d{4}(?!\d)")
# A bracket of year words ("<year>", "[yyyy]", "{{.CurrentYear}}",
# "[$date-of-document]") or of years ("[2019]", "[2019-present]"), which reads
# as a year: a sign before it starts a notice, and a name after it, or on the
# next line, is read as after a year.
YEAR_BRACKET = re.compile(r"(?<![<\[{])[<\[{]{1,3}[ \t]{0,5}([\w$.'–-](?:[\w$.' \t,+–-]{0,58}[\w$.'+–-])?)"
                          r"[ \t]{0,5}[>\]}]+")
# A short bracket, which may be a template.
BRACKET = re.compile(r"(?<![<\[{])[<\[{]{1,3}[^<>\[\]{}\n]{1,200}[>\]}]{1,3}")
YEAR_WORDS = {"year", "years", "yyyy", "yy", "date", "dates"}
YEAR_FILLER = YEAR_WORDS | {"the", "of", "current", "now", "this", "copyright", "document", "publication", "insert",
                            "enter", "your", "here", "first", "s"}
# Between holders on one line. What follows a separator is another notice when
# it starts with a year, and otherwise stays part of the holder, so that the
# holder is reviewed rather than cut short.
SEPARATOR = re.compile(r"\s{2,}|\s*;\s*|\s+-\s+|\s+\|\s+")
LEADING_YEARS = re.compile(r"(?i)^(?:\(c\)|©)?\s*(?:" + YEARS + r")?(?:\(c\)|©)?\s*(?:by\s+)?")
STARTS_WITH_YEAR = re.compile(r"(?i)^(?:\(c\)|©)?\s*\d{4}")
CONTINUES = re.compile(r"(?i)(?:,|\band|&)\s*$")
# A comment that says its code comes from elsewhere, near a link to another
# project: a URL, or a domain path such as github.com/owner/repo. A link to an
# RFC on ietf.org or rfc-editor.org counts only after a word that says code was
# copied: RFCs published under the IETF Trust Legal Provisions license their
# Code Components under BSD terms.
LINK_AHEAD = r"(?:\s*:\s*|\s+)(?=\S*(?:://|www\.|\.[a-z]{2,}/))"  # a link follows
ADAPTED = re.compile(r"(?i)(?<![a-z0-9])(?:adapted|ported|port\s+of|translated|copied|derived|taken|borrowed|"
                     r"lifted|stolen|took|vendored|fork(?:ed)?\s+(?:of|from)|version\s+of|inspired\s+by|src\s+from|"
                     r"(?:based|modell?ed)\s+(?:heavily\s+|largely\s+|closely\s+|loosely\s+)?(?:on|upon)|"
                     r"originally\s+(?:from|written|by)|originat(?:ed|es|ing)\s+(?:from|in)|"
                     r"(?:simplified|extracted|reproduced|excerpt(?:ed)?|cop(?:y|ies))\s+(?:of|from)|"
                     r"(?:comes?|is|are)\s+from)(?![a-z0-9])|\bfrom\s*:\s*$|^(?:[-+*]\s+)?(?:source|origin)\s*:\s*$"
                     r"|^(?:[-+*]\s+)?(?:from|source|origin(?:al)?(?:\s+source)?|code\s+(?:is\s+)?(?:taken\s+)?from)"
                     + LINK_AHEAD)
COPIED = re.compile(r"(?i)(?<![a-z0-9])(?:adapted|ported|port\s+of|translated|copied|taken|borrowed|lifted|"
                    r"stolen|took|vendored|src\s+from|fork(?:ed)?\s+(?:of|from)|"
                    r"(?:simplified|extracted|reproduced|excerpt(?:ed)?|cop(?:y|ies))\s+(?:of|from))(?![a-z0-9])"
                    r"|^(?:[-+*]\s+)?(?:code\s+(?:is\s+)?(?:taken\s+)?)?from" + LINK_AHEAD)
URL = re.compile(r"(?i)(?:\b[a-z][a-z0-9+.-]{0,30}://|\bwww\."
                 r"|(?<![a-z0-9@.-])(?=(?:[a-z0-9-]+\.)+[a-z]{2,}/[\w~%-])"  # a domain path
                 r"|(?<=@)(?=(?:[a-z0-9-]+\.)+[a-z]{2,}:[\w~.-]+/))"  # a git remote: git@host:owner/repo
                 r"([^\s/)>\]\"'`<]+)(/[^\s)>\]\"'`<]*)?")
LINK_DEFINITION = re.compile(r"^\[([^\]]+)\]:\s*(\S+)")
# Hosts of the Go project. pkg.go.dev and godoc.org document every module:
# only their standard library and golang.org/x pages are Go's.
OWN_HOSTS = ("go.dev", "golang.org", "tip.golang.org", "blog.golang.org", "play.golang.org", "tour.golang.org",
             "go.googlesource.com", "go-review.googlesource.com", "golang.google.cn")
DOC_HOSTS = ("pkg.go.dev", "godoc.org")
GO_REPOSITORIES = ("go", "arch", "crypto", "exp", "image", "mod", "net", "oauth2", "sync", "sys", "telemetry", "term",
                   "text", "time", "tools", "vuln", "website", "xerrors")
IETF_HOSTS = ("ietf.org", "rfc-editor.org")
# A licence file: LICENSE, COPYING.LESSER, LICENSE-MIT, LICENSE-Go.txt...
LICENCE_FILE = re.compile(r"/(?:licen[cs]e|copying)(?:[-_.](?:mit|apache(?:-?2(?:\.0)?)?|bsd(?:-\d-clause)?|isc|"
                          r"mpl(?:-?2(?:\.0)?)?|[al]?gpl(?:-?[23](?:\.0)?)?|lesser|lib|third[-_]?party|txt|md|rst|"
                          r"html?)|[-_]go)*$")
FORGES = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht", "sr.ht", "salsa.debian.org",
          "raw.githubusercontent.com", "gist.github.com", "codeload.github.com")
# Licence texts, which comments link to without adapting anything.
LICENCE_URL = re.compile(r"(?i)^(?:[\w-]+\.)*(?:apache\.org/licenses|opensource\.org/licen[cs]es|gnu\.org/(?:licenses|"
                         r"copyleft)|mozilla\.org/(?:en-us/)?mpl|creativecommons\.org/(?:licenses|publicdomain)|"
                         r"spdx\.org/licenses|unicode\.org/(?:copyright|license))")
COMMENT_MARK = re.compile(r"^\s*(?://+|/\*+|\*+(?!/)|#+|;+|<!--|\{\{/\*)\s?")
UNNAMED = "(no holder after the year)"
# An SPDX tag, which reads as "Copyright".
SPDX_TAG = re.compile(r"(?i)SPDX-FileCopyrightText\s*:\s*(?:copyright\b)?")


def die(message):
    sys.stderr.write("error: " + message + "\n")
    sys.exit(1)


def warn(message):
    sys.stderr.write("warning: " + message + "\n")


def read_text(path):
    # Bytes that are not UTF-8 are kept as they are (surrogateescape); line
    # ends become LF and a byte order mark is dropped.
    with open(path, "rb") as handle:
        data = handle.read()
    text = data.decode("utf-8", "surrogateescape").replace("\r\n", "\n")
    return text[1:] if text.startswith("﻿") else text


def json_stream(path):
    text = read_text(path)
    decoder = json.JSONDecoder()
    index = 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            return
        value, index = decoder.raw_decode(text, index)
        yield value


def holder_key(holder):
    """Compares holders whatever their spacing, case, punctuation, brackets and
    "The"."""
    key = re.sub(r"[.,<>\[\]{}]", " ", holder.lower())
    key = re.sub(r"\s+", " ", key).strip()
    return re.sub(r"^the ", "", key)


def bare(line):
    """A line without its comment markers."""
    return COMMENT_MARK.sub("", line).replace("*/", " ").replace("-->", " ").strip()


def tidy(holder):
    holder = re.sub(r"\s+", " ", holder).strip(" \t*/#;:-.,|")
    # Years after the name, taken from the end one at a time: "IBM Corp. 2007".
    end = len(holder)
    while True:
        year = YEAR_ITEM.search(holder, max(0, end - 32), end)
        if not year:
            return holder[:end].strip(" \t*/#;:-.,|")
        end = year.start()


def after_templates(text, position, end, closed):
    """Where the text after the templates at position starts ("<name of
    author> ", "[Your Name], "), or None when no template starts there. A
    tag that the text closes (closed: the names of its closing tags) is
    markup, not a template."""
    found = None
    while True:
        template = TEMPLATE.match(text, position, end)
        tag = HTML_TAG.match(text, SPACES.match(text, position, end).end(), end)
        if not template or (tag and tag.group(1).lower() in closed):
            break
        found = position = AFTER_TEMPLATE.match(text, template.end(), end).end()
    return found


def as_years(text, closed):
    """text with the brackets of year words or years (YEAR_BRACKET) written
    as years; closed names the closing tags of the text. The text of a
    Markdown link ("[2019](target)") is left as written, for the page form
    (plain_lines()) to read."""
    def year(match):
        inner = match.group(1)
        if match.group(0).startswith("[") and text.startswith("(", match.end()):
            return match.group(0)  # the text of a Markdown link: "[2019](target)"
        if re.fullmatch(r"(?i)\d{4}\+?(?:(?:\s*[-–,]\s*|\s+)(?:\d{2,4}\+?|present))*\.?", inner):
            value = inner
        else:
            words = [word.lower() for word in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", inner)]
            if not words or not set(words) <= YEAR_FILLER or not set(words) & YEAR_WORDS \
                    or (match.group(0).startswith("<") and re.match(r"[\w:-]*", inner).group(0).lower() in closed):
                return match.group(0)
            # "<Copyright Date>" keeps a notice start.
            value = ("© " if "copyright" in words else "") + "0000"
        before = text[match.start() - 1:match.start()]
        after = text[match.end():match.end() + 1]
        return (" " if re.match(r"\w", before) else "") + value + (" " if re.match(r"\w", after) else "")
    return YEAR_BRACKET.sub(year, text) if re.search(r"[<\[{]", text) else text


def parse_holders(line, source=False, page=False):
    """The copyright notices of a line: (holder, continued) pairs.

    continued is True when the last holder goes on to the next line: nothing
    after a year or sign, only templates after a year that no template stands
    for ("Copyright (c) 2019 <Authors>"), a bare "Copyright:" at the start of
    the comment text, or a name that ends with a comma, "and" or "&". source
    is True for comments and embedded files, where a sign before a name also
    starts a notice. page is True for a line as it reads in a page
    (plain_lines()), where a tag left is text ("&lt;Name&gt;"); as written, a
    holder that starts with a tag is left to the page form, unless the notice
    is in a Markdown link target on the line, which the page form drops.
    """
    text = SPDX_TAG.sub("Copyright ", line)
    closed = {name.lower() for name in CLOSING_TAG.findall(text)} if re.search(r"[<\[{]", text) else set()
    text = as_years(text, closed)
    starts = [(match.start(), match.end(), match.group(0)) for match in NOTICE_START.finditer(text)]
    if source:
        marks = re.match(r"[\s/*#;!<>{}-]*", text).end()  # comment markers before the text
        for match in SIGN_NAME.finditer(text):
            # At the start of the comment text, or after "|" or " -".
            before = match.start()
            while before and text[before - 1].isspace():
                before -= 1
            banner = text[before - 1:before] == "|" \
                or (text[before - 1:before] == "-" and text[before - 2:before - 1].isspace())
            if (match.group(0) == "©" and match.start() <= marks) or banner:
                starts.append((match.start(), match.end(), match.group(0)))
    # A start inside the sign, years and templates that open the previous
    # notice is part of it: "Copyright (c) 2017 Name", "[yyyy] [name of
    # copyright owner]".
    kept = []
    for begin, end, word in sorted(starts):
        if not kept or begin >= kept[-1][3]:
            after = AFTER_START_HEAD.match(text, end).end()
            skipped = after_templates(text, after, len(text), closed)
            kept.append((begin, end, word, after if skipped is None else skipped))
    found = []
    enders = [match.start() for match in re.finditer(r"\*/|-->", text)] + [len(text)]
    lead = re.match(r"(?:[\s/*#;!<>{}-]|\([cC]\)|©)*", text).end()  # where the comment text starts
    targets = None  # the Markdown link targets of the line
    for number, (begin, end, word, _) in enumerate(kept):
        limit = kept[number + 1][0] if number + 1 < len(kept) else len(text)
        # The comment ends at */ or -->, and the notice with it.
        stop = enders[bisect.bisect_left(enders, end)]
        ended = stop < limit
        match = AFTER_START.match(text, end, min(stop, limit))
        sign = match.group(1) or match.group(3) or word.lower() != "copyright"
        # Templates name nobody, but a name may follow them: "<year> Name".
        start = match.start(4)
        templates = after_templates(text, start, min(stop, limit), closed)
        if templates is not None:
            start = templates
        rest = text[start:min(stop, limit)]
        if not match.group(2) and not sign:
            again = AFTER_START_HEAD.match(text, start, min(stop, limit))
            if again.group(1) or again.group(2) or again.group(3):
                # A year or a sign after templates (and perhaps "by"), or
                # after "by" or "of": "<name of author> <year> Name",
                # "Copyright by 2019 Name".
                match, sign = AFTER_START.match(text, start, min(stop, limit)), True
                skipped = after_templates(text, match.start(4), min(stop, limit), closed)
                start = match.start(4) if skipped is None else skipped
                rest = text[start:min(stop, limit)]
                templates = skipped
        if not match.group(2) and not sign and templates is not None:
            if not re.match(r"[\[{]?\s*[A-Z]", rest) or PROSE.match(rest):
                continue  # "Copyright <Enter> owner"
        elif not match.group(2) and not sign:
            # Without a year or a sign, "Copyright Name" is a notice at the
            # start of the comment text, and elsewhere when only a name
            # follows. A bare "Copyright:" at the start goes on to the next
            # line.
            at_start = begin <= lead
            if not rest.strip(" \t:."):
                if at_start and not ended:
                    found.append(("", True))
                continue
            if not re.match(r"[\[{]?\s*[A-Z]", rest) or PROSE.match(rest) \
                    or not (at_start or NAME_ONLY.match(re.sub(r"\(\s*\)", " ", CONTACT.sub(" ", rest)))):
                continue
        if not page and HTML_TAG.match(text, SPACES.match(text, start, stop).end(), stop):
            # "<b>Name</b>", "<a href="/copyright">Name</a>", which the page
            # form reads, unless the notice is in a link target on the line,
            # which the page form drops: "[x](Copyright 2019 <b>Name</b>)".
            if targets is None:
                targets = [(link.start(2), link.end(2)) for link in MARKDOWN_LINK.finditer(text)]
            inside = bisect.bisect_right(targets, (begin, len(text) + 1)) - 1
            if inside < 0 or begin >= targets[inside][1]:
                continue
        # The holder ends at licence prose, which may name the next notice
        # ("Extensions copyright (c) 2011 X"), or at the next notice. Prose
        # cannot run past the next notice, but may look past its word and the
        # spaces after it.
        reach = WORD_SPACES.match(text, limit).end() + len("copyright") + 1
        tail = text[start:min(stop, max(limit + 64, reach))]
        prose = HOLDER_END.search(tail)
        cut = min(prose.start() if prose else len(tail), limit - start)
        rest = re.sub(r"\(\s*\)", " ", CONTACT.sub(" ", tail[:cut]))
        continued = cut == len(tail) and not ended and bool(CONTINUES.search(rest))
        parts = SEPARATOR.split(rest)
        holders = [parts[0]]
        for part in parts[1:]:
            if STARTS_WITH_YEAR.match(part.strip()):
                holders.append(LEADING_YEARS.sub("", part.strip()))
            else:
                holders[-1] += " " + part
        # A part that holds only a year ("Name  2021") names nobody.
        holders = [holder for holder in (tidy(holder) for holder in holders) if holder] or [""]
        if not holders[-1]:
            if not (match.group(2) or sign) or (templates is not None and not REAL_YEAR.search(match.group(2) or "")):
                continue  # "[yyyy] [name of copyright owner]"
            # Nothing, or only templates, after a year: the name may be on
            # the next line ("Copyright (c) 2019 <Authors>").
            continued = not ended
        found.extend((holder, False) for holder in holders[:-1])
        found.append((holders[-1], continued))
    return found


def year_text(line):
    """A line as parse_holders() reads its notices, without comment marks:
    (text, closing tag names), the SPDX tag read as "Copyright" and the
    brackets of year words or years as years (as_years())."""
    line = SPDX_TAG.sub("Copyright ", bare(line))
    closed = {name.lower() for name in CLOSING_TAG.findall(line)}
    return as_years(line, closed), closed


def dated(text, closed):
    """Whether a notice start in text (from year_text()) is followed by a
    year, perhaps after "by" or "of", or after templates and perhaps "by",
    even when the notice names nobody: "Copyright (c) {{.CurrentYear}}
    <Authors>", "Copyright <author> <year> <Authors>"."""
    reach = 0  # a start within the templates after another leads to the same place
    for start in NOTICE_START.finditer(text):
        if start.start() < reach:
            continue
        head = AFTER_START_HEAD.match(text, start.end())
        if not head.group(2):
            skipped = after_templates(text, head.end(), len(text), closed)
            head = AFTER_START_HEAD.match(text, head.end() if skipped is None else skipped)
        if head.group(2):
            return True
        reach = head.end()
    return False


def holders_in(lines, source=False, page=False):
    """The copyright holders named in a block of lines (a comment); page as
    for parse_holders()."""
    holders = []
    noticed = False
    for index, line in enumerate(lines):
        pairs = parse_holders(line, source, page)
        years, tags = year_text(line)
        if noticed and STARTS_WITH_YEAR.match(years):
            # A further notice under the first: "//         2016 Bob Jones",
            # and one before a notice: "//   2016 Bob Jones, (c) 2017 Name".
            first = NOTICE_START.search(years)
            if not pairs:
                pairs = parse_holders("Copyright " + years, source, page)
            elif first and first.start() > 0:
                pairs = [(holder, False) for holder, _ in parse_holders("Copyright " + years[:first.start()], source,
                                                                       page) if holder] + pairs
        # A notice with a year sets it, even when it names nobody: "Copyright
        # (c) {{.CurrentYear}} <Authors>".
        noticed = noticed or bool(pairs) or dated(years, tags)
        # With a year that no template stands for, a notice that finds only
        # templates after it names nobody: "(no holder after the year)".
        real = REAL_YEAR.search(years)
        done = {}  # notices of a line with nothing after the year go on alike
        for holder, continued in pairs:
            key = (holder, continued)
            if key in done:
                holders.extend(done[key])
                continue
            mark = len(holders)
            following = index + 1
            template = False  # a next line with templates only, which names nobody: "<name of author>"
            while continued and following < len(lines) and following - index <= 5 \
                    and not NOTICE_START.search(BRACKET.sub(
                        lambda match: " " if TEMPLATE.fullmatch(match.group(0)) else match.group(0), lines[following])):
                rest = bare(lines[following])
                closing = {name.lower() for name in CLOSING_TAG.findall(rest)}
                rest = LEADING_YEARS.sub("", as_years(rest, closing))
                skipped = after_templates(rest, 0, len(rest), closing)
                if skipped is not None:
                    rest = rest[skipped:]
                    if not rest.strip():
                        template = True
                        following += 1
                        continue  # the name may be on the next line
                rest = re.sub(r"\(\s*\)", " ", CONTACT.sub(" ", rest))
                prose = HOLDER_END.search(rest)
                holder = tidy(", ".join(item for item in (holder, tidy(rest[:prose.start()] if prose else rest))
                                        if item))
                continued = not prose and bool(CONTINUES.search(rest))
                following += 1
            if holder or not template or real:
                holders.append(holder or UNNAMED)
            done[key] = holders[mark:]
    return holders


def gnu_terms(text, licence_text):
    """The GNU licences a text names, as (kind, version) pairs."""
    terms = set()

    def version(value):
        return re.sub(r"\.0$", "", value) if value else None

    def near(source, match, length):
        tail = source[match.end():match.end() + length]
        found = NEAR_VERSION.search(tail)
        # A nearby version may belong to a second licence in the same file.
        if found and any(pattern.search(tail[:found.start()]) for pattern in (GNU_ANY, GNU_LOOSE, GNU_SHORT)):
            return None
        return version(found.group(1)) if found else None

    def kind(name):
        return KINDS[(name or "").strip().upper() or None]

    def mentions(source):
        found = {(kind(match.group(1)), near(source, match, 80)) for match in GNU_ANY.finditer(source)}
        return found | {(kind(match.group(1) or match.group(2)), near(source, match, 80))
                        for match in GNU_LOOSE.finditer(source)}

    if licence_text:
        # Exclude secondary references before every pass (including short
        # names), while retaining adjacent declarations in the same file.
        text = MPL_SECONDARY.sub(" ", text)
        for match in GNU_HEADING.finditer(text):
            found = match.group(2)
            if not found:
                after = NEXT_VERSION.match(text, match.end())
                found = after.group(1) if after else None
            terms.add((kind(match.group(1)), version(found)))
        if ("gpl", "3") in terms:
            text = GPL_REFERENCES.sub(" ", text)
        for match in GNU_UNDER.finditer(text):
            terms.add((kind(match.group(1)), near(text, match, 80)))
    for match in GNU_NOTICE.finditer(text):
        found = NEAR_VERSION.search(match.group(0))
        terms.add((kind(match.group(1)), version(found.group(1)) if found else near(text, match, 200)))
    for match in GNU_SHORT.finditer(text):
        terms.add((kind(match.group(1)), version(match.group(2))))
    return terms | mentions(text)


PACKAGE_COMMENT = re.compile(r"//\s*Package\s+\w")
DIRECTIVE = re.compile(r"//(?:go:|\s*\+build\b)")


def comment_units(text, go_file, raws=None):
    """The comments of a C-like source file: runs of // comments on
    consecutive lines, and /* */ blocks. Strings, character and rune literals
    and Go raw strings are skipped; the text of each raw string is added to
    raws, which is read like an embedded file. A comment alone on its line
    keeps the whole line; a comment after code keeps only its own text."""
    lines = text.split("\n")
    units = []  # (first line, lines)
    run = None  # [first line, last line, lines]
    block = None  # [first line, lines]
    raw = None  # the lines of the raw string being read

    def flush():
        if run is not None and run[2]:
            units.append((run[0], run[2]))

    for number, line in enumerate(lines):
        if block is not None and not line:
            block[1].append(line)
            continue
        if raw is not None and not line:
            raw.append(line)
            continue
        position = 0
        quote = None
        while position < len(line):
            if block is not None:
                end = line.find("*/", position)
                if end < 0:
                    block[1].append(line if position == 0 else line[position:])
                    break
                block[1].append(line[:end + 2] if position == 0 and not line[end + 2:].strip()
                                else line[position:end + 2])
                units.append((block[0], block[1]))
                block = None
                position = end + 2
                continue
            if raw is not None:
                end = line.find("`", position)
                if end < 0:
                    raw.append(line[position:])
                    break
                raw.append(line[position:end])
                if raws is not None:
                    raws.append("\n".join(raw))
                raw = None
                position = end + 1
                continue
            char = line[position]
            if quote:
                if char == "\\":
                    position += 2
                    continue
                if char == quote:
                    quote = None
                position += 1
                continue
            if line.startswith("//", position):
                piece = line if not line[:position].strip() else line[position:]
                follows = run is not None and run[1] == number - 1
                if DIRECTIVE.match(line, position):
                    if follows:
                        run[1] = number
                elif follows and not (go_file and run[2] and PACKAGE_COMMENT.match(line, position)):
                    run[1] = number
                    run[2].append(piece)
                else:
                    flush()
                    run = [number, number, [piece]]
                break
            if line.startswith("/*", position):
                end = line.find("*/", position + 2)
                own = not line[:position].strip()
                if end < 0:
                    block = [number, [line if own else line[position:]]]
                    break
                units.append((number, [line if own and not line[end + 2:].strip() else line[position:end + 2]]))
                position = end + 2
                continue
            if char in "\"'":
                quote = char
            elif char == "`" and go_file:
                raw = []
            position += 1
    flush()
    if block is not None:
        units.append((block[0], block[1]))
    return [unit for _, unit in sorted(units, key=lambda item: item[0])]


HTML_TAG = re.compile(r"</?([A-Za-z][\w:-]*)(?:\s[^<>]{0,2000})?/?>")
MARKDOWN_LINK = re.compile(r"\[([^\[\]]{1,500})\](\((?:[^()]|\([^()]{0,500}\)){0,2000}\)|\[[^\[\]]{0,500}\])")


def plain_lines(lines):
    """Lines as they read in a page: tags and the targets of Markdown links
    removed, also when they span lines, and HTML entities decoded. A
    placeholder such as <year> or <name of author> stays, unless </year>
    closes it, and so do the brackets of link text that is a bracket of year
    words or years ("[yyyy]"). The result has one line for each line given."""
    text = "\n".join(lines)
    closed = set(re.findall(r"</([a-z][\w:-]*)", text.lower()))

    def tag(match):
        if PLACEHOLDER_TAG.fullmatch(match.group(0)) and match.group(1).lower() not in closed:
            return match.group(0)
        return " " + "\n" * match.group(0).count("\n")
    text = HTML_TAG.sub(tag, text)

    def link(match):
        # Link text that is a bracket of year words or years keeps its
        # brackets, so that it reads as a year: "Copyright [yyyy](target) Name",
        # and a space after them, so that what follows the link cannot read
        # as its target: "Copyright [2019](target)(c) Name".
        bracket = "[" + match.group(1) + "]"
        kept = YEAR_BRACKET.fullmatch(bracket) and as_years(bracket, set()) != bracket
        return (bracket + " " if kept else match.group(1)) + "\n" * match.group(2).count("\n")
    text = MARKDOWN_LINK.sub(link, text)
    return [html.unescape(line) for line in text.split("\n")]


def text_units(text):
    """The notices of an embedded text file or a raw string: each line that
    holds a notice (notice(): one that names a holder, as written or as it
    reads in a page (plain_lines()), or one that names nobody after a year,
    after a sign ("Copyright (c)") or after a bare "Copyright" or "Copyright:"
    at the start of its text),
    with the /* */ or <!-- --> block around it (up to 40 lines each side), the
    comment lines around it (up to 20) and the plain lines that go on with
    them, or the lines that follow it up to a blank line (up to 40). Each
    unit is (lines as printed, the forms of the lines to read for holders:
    as written, and as they read). Of the lines that follow a plain line,
    those are read that hold a notice or go on with a line read before them
    (a holder that goes on, a line of templates only, a year and a name, or
    a comment line under a comment line), and the lines that go on so past
    them join the unit, up to 80 lines from the first; a notice within the 40
    lines gets no unit of its own, and the first notice past them gets one
    too."""
    lines = text.split("\n")
    readable = plain_lines(lines)
    block_of = {}
    opened = closer = None
    for index, line in enumerate(lines):
        position = 0
        while True:
            if opened is None:
                found = [(line.find(opener, position), opener, end) for opener, end in (("/*", "*/"), ("<!--", "-->"))
                         if line.find(opener, position) >= 0]
                if not found:
                    break
                column, opener, closer = min(found)
                opened, position = index, column + len(opener)
            column = line.find(closer, position)
            if column < 0:
                break
            for inner in range(opened, index + 1):
                block_of.setdefault(inner, (opened, index))
            opened, position = None, column + len(closer)
    if opened is not None:
        for inner in range(opened, len(lines)):
            block_of.setdefault(inner, (opened, len(lines) - 1))
    def commented(number):
        return bool(COMMENT_MARK.match(lines[number])) or number in block_of

    def holders(number):
        """The notices of line number, as written and as it reads."""
        return parse_holders(lines[number], True), parse_holders(readable[number], True, True)

    def notice(number):
        """Whether line number holds a notice: one that names a holder, or one
        that names nobody after a year (a year line under it is read), after a
        sign ("Copyright (c)") or after a bare "Copyright" or "Copyright:" at
        the start of its text."""
        return any(holders(number)) or any(dated(*year_text(item)) for item in (lines[number], readable[number]))

    def templates_only(item):
        """Whether a line holds templates only, which holders_in() skips when
        a notice goes on to the next line: "<name of author>"."""
        rest = bare(item)
        closing = {name.lower() for name in CLOSING_TAG.findall(rest)}
        rest = LEADING_YEARS.sub("", as_years(rest, closing))
        skipped = after_templates(rest, 0, len(rest), closing)
        return skipped is not None and not rest[skipped:].strip()

    def continues(previous, following):
        """Whether line following goes on with what line previous names."""
        before, after = (lines[previous], readable[previous]), (lines[following], readable[following])
        return (commented(previous) and commented(following)) \
            or any(templates_only(item) for item in before) \
            or any(CONTINUES.search(bare(item)) for item in before) \
            or any(pairs and pairs[-1][1] for pairs in holders(previous)) \
            or any(STARTS_WITH_YEAR.match(item) and re.match(r"(?:the\s+)?[A-Z]", LEADING_YEARS.sub("", item))
                   for item in (as_years(bare(item), set()) for item in after))

    units = []
    plain_end = -1  # the last line of the previous unit of plain lines
    for index, line in enumerate(lines):
        if index <= plain_end or not notice(index):
            continue  # no notice, or one that the unit above prints and reads
        if index in block_of:
            first, last = block_of[index]
            first, last = max(first, index - 40), min(last, index + 40)
        elif not COMMENT_MARK.match(line):
            # Holders are read from the lines of the window that name one or
            # go on with a line read before them; other lines are only shown.
            # Lines that go on so past the window join it (blank lines only
            # within a /* */ or <!-- --> block); the first notice among them
            # gets a unit of its own too.
            first = last = index
            while last + 1 < len(lines) and last - index < 40 and lines[last + 1].strip():
                last += 1
            kept = [index]
            following = index + 1
            own = None
            while following < len(lines):
                goes_on = kept[-1] == following - 1 and continues(following - 1, following)
                if following > last:
                    if not goes_on or following - index >= 80 \
                            or not (lines[following].strip() or following in block_of):
                        break
                    if own is None and notice(following):
                        own = following
                    last = following
                if goes_on or notice(following):
                    kept.append(following)
                following += 1
            plain_end = last if own is None else own - 1
            written = [item.strip() for item in lines[first:last + 1]]
            forms = [[lines[item].strip() for item in kept], [readable[item].strip() for item in kept]]
            units.append((written, forms if forms[1] != forms[0] else forms[:1]))
            continue
        else:
            first = last = index
            while first > 0 and index - first < 20 and COMMENT_MARK.match(lines[first - 1]) \
                    and lines[first - 1].strip():
                first -= 1
            while last + 1 < len(lines) and last - index < 20 and COMMENT_MARK.match(lines[last + 1]) \
                    and lines[last + 1].strip():
                last += 1
            # Plain lines that go on with it: a wrapped list item, a year and
            # a name.
            while last + 1 < len(lines) and last - index < 25 and lines[last + 1].strip() \
                    and not commented(last + 1) and continues(last, last + 1):
                last += 1
        written = [item.strip() for item in lines[first:last + 1]]
        read = [item.strip() for item in readable[first:last + 1]]
        units.append((written, [written] + ([read] if read != written else [])))
    return units


def is_text(path):
    """Text: no control byte but tab, line ends, vertical tab, form feed and
    escape (C1 bytes are printable in Windows-1252)."""
    with open(path, "rb") as handle:
        return not re.search(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f]", handle.read())


def module_token(path):
    # The module path as a whole token: not part of a longer path, and not the
    # module of a major-version suffix such as /v2. A full stop may end it.
    return re.compile(r"(?<![A-Za-z0-9_.\-/])" + re.escape(path)
                      + r"(?![A-Za-z0-9_\-]|\.[A-Za-z0-9]|/[A-Za-z0-9])")


def version_token(version):
    return re.compile(r"(?<![\w.])" + re.escape(version) + r"(?![\w+\-]|\.[0-9A-Za-z])")


def glob(pattern):
    """A file pattern: * and ? stay within a directory, ** crosses them."""
    out = ""
    index = 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            out += ".*"
            index += 2
        elif pattern[index] == "*":
            out += "[^/]*"
            index += 1
        elif pattern[index] == "?":
            out += "[^/]"
            index += 1
        else:
            out += re.escape(pattern[index])
            index += 1
    return re.compile(out + r"\Z")


def matching(relative, patterns):
    """The patterns, (text, regex) pairs, that a relative path matches."""
    return [text for text, regex in patterns if regex.match(relative)]


def url_key(host, path):
    """A link as host and path, lower case, without scheme, user, www., port
    or the .git of a repository."""
    host, _, after = host.lower().split("@")[-1].partition(":")
    if after and not after.isdigit():
        path = "/" + after + (path or "")  # scp-style: git@host:owner/repo
    host = host[4:] if host.startswith("www.") else host
    return re.sub(r"\.git(?=$|[/#?])", "", (host + (path or "").lower()).rstrip(".,;:!?)"), count=1)


def under(key, base):
    """Whether a link (url_key) is base or a page under it."""
    return key == base or any(key.startswith(base + mark) for mark in "/#?")


def source_matches(key, source):
    """Whether a link matches a source of review.json: the same page, whatever
    its #fragment, or, for a source that ends in /*, any page under it."""
    if source.endswith("/*"):
        return under(key, source[:-2])
    return key.split("#")[0].rstrip("/") == source.split("#")[0]


def foreign(module_path, key, copied):
    """Whether a link (url_key) is to another project than Go and the module."""
    host, _, path = key.partition("/")
    page = re.split(r"[#?]", key)[0]
    # A licence file, on a forge in a file view: owner/repo/blob/..., or
    # .../-/blob/... on GitLab.
    view = "blob|raw|src" if host in ("bitbucket.org", "codeberg.org") else "blob|raw"
    licence_file = bool(LICENCE_FILE.search(page)) and host not in DOC_HOSTS \
        and (host not in FORGES or host == "raw.githubusercontent.com"
             or bool(re.match(r"[^/]+/[^/]+/(?:%s)/|(?:[^/]+/){2,}-/(?:blob|raw)/" % view, page.partition("/")[2])))
    if LICENCE_URL.match(key) or host in OWN_HOSTS or licence_file:
        return False
    own = []
    if module_path != STD:
        parts = module_path.lower().split("/")
        own = [module_path.lower()] + (["/".join(parts[:3])] if parts[0] == "github.com" else [])
    if host in DOC_HOSTS or (host == "golang.org" and path.startswith("pkg/")):
        page = path[4:] if path.startswith("pkg/") else path
        return "." in page.split("/")[0] and not page.startswith("golang.org/x/") \
            and not any(under(page, item) for item in own)
    if host == "github.com" and path.split("/")[0] == "golang" and path.split("/")[1:2] \
            and path.split("/")[1] in GO_REPOSITORIES:
        return False
    if not copied and any(host == ietf or host.endswith("." + ietf) for ietf in IETF_HOSTS):
        return False
    return not any(under(key, item) for item in own)


def emphasis(line):
    """The * that opens emphasis at the start of a line ("**Adapted from"),
    which bare() takes for a comment marker."""
    return "*" if re.match(r"\s*\*+(?=[^\s*/])", line) else ""


def links(text, lead=""):
    """The links of a text as url_key; a domain path without a scheme counts
    when its host is in lower case or a forge's, unlike a Go selector such as
    io.Reader/io.Writer. A link loses the closing _ and * marks of the run of
    marks that starts its word or the text (or lead, see emphasis()):
    _emphasis_, **bold**, **_both_**."""
    keys = []
    for match in URL.finditer(text):
        host = match.group(1).split(":")[0]
        if re.match(r"(?i)[a-z][a-z0-9+.-]*://|www\.", match.group(0)) or not re.search(r"[A-Z]", host) \
                or host.lower() in FORGES:
            before = text[max(0, match.start() - 80):match.start()]
            token = before.split()[-1] if before.strip() and not before[-1].isspace() else ""
            opening = re.match(r"[_*]*", token.lstrip("([<\"'")).group(0) + re.match(r"[_*]*", text.lstrip()).group(0)
            marks = "".join(sorted(set(opening + lead)))
            name, path = match.group(1), match.group(2)
            if marks:
                if path:
                    path = path.rstrip(".,;:!?)" + marks)
                else:
                    name = name.rstrip(".,;:!?)" + marks)
            keys.append(url_key(name, path))
    return keys


def adapted_hits(lines, module_path):
    """The lines of a comment or text that say its code comes from another
    project, with the links to other projects within three lines of each, and
    those that a [reference] on these lines names: (line, [url_key])."""
    leads = [emphasis(line) for line in lines]
    lines = [bare(line).strip() for line in lines]
    definitions = {}
    for line in lines:
        match = LINK_DEFINITION.match(line)
        if match:
            definitions[match.group(1).lower()] = match.group(2)
    hits = []
    for index, line in enumerate(lines):
        if not ADAPTED.search(line):
            continue
        copied = bool(COPIED.search(line))
        near = list(zip(lines, leads))[max(0, index - 3):index + 4]
        near = near + [(definitions[name.lower()], "") for text, _ in near
                       for name in re.findall(r"\[([^\[\]]+)\]", text) if name.lower() in definitions]
        keys = sorted({key for text, lead in near for key in links(text, lead) if foreign(module_path, key, copied)})
        if keys:
            hits.append((line, keys))
    return hits


def load_review(path, licence_dir):
    """review.json, checked before anything is written."""
    def unique(pairs):
        keys = [key for key, _ in pairs]
        for key in keys:
            if keys.count(key) > 1:
                die("%s repeats the key %r in one object" % (path, key))
        return dict(pairs)

    try:
        review = json.loads(read_text(path), object_pairs_hook=unique)
    except ValueError as error:
        die("%s is not valid JSON: %s" % (path, error))

    def table(value, where, keys=None, required=()):
        if not isinstance(value, dict):
            die("%s: %s must be an object" % (path, where))
        if keys is not None:
            for key in sorted(set(value) - set(keys)):
                die("%s: %s has an unknown key %r" % (path, where, key))
        for key in required:
            if key not in value:
                die("%s: %s needs %r" % (path, where, key))
        return value

    def text(value, where):
        if not isinstance(value, str) or not value.strip():
            die("%s: %s must be a non-empty string" % (path, where))
        return value

    def patterns(value, where):
        if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
            die("%s: %s must be a non-empty list of file patterns" % (path, where))
        return [(item, glob(item)) for item in value]

    def sources(value, where):
        if value is None:
            return []
        if not isinstance(value, list) or not value or not all(isinstance(item, str) and item.strip()
                                                               for item in value):
            die("%s: %s must be a non-empty list of links" % (path, where))
        result = []
        for item in value:
            source = re.sub(r"^(?:[a-z][a-z0-9+.-]*://)?(?:www\.)?", "", item.strip().lower()).rstrip("/")
            source = re.sub(r"\.git(?=$|[/#?])", "", source, count=1)
            host, _, rest = source.partition("/")
            segments = [segment for segment in re.split(r"[/#?]", rest) if segment and segment != "*"]
            # owner/repo, a section and a page, or a module path on pkg.go.dev.
            needed = 3 if host in DOC_HOSTS and segments[:1] and segments[0] in FORGES else 2
            if source.endswith("/*") and len(segments) < needed:
                die("%s: %s: %r covers a whole site, owner or section, not a project" % (path, where, item))
            result.append(source)
        return result

    def entries(section, keys):
        # {module: [{"files": [...], "why": "...", "sources": [...]}]}
        result = {}
        for module, items in table(review.get(section, {}), section).items():
            if not isinstance(items, list) or not items:
                die("%s: %s.%s must be a non-empty list" % (path, section, module))
            for number, entry in enumerate(items):
                where = "%s.%s[%d]" % (section, module, number)
                table(entry, where, ("files", "why") + keys, ("files", "why"))
                text(entry["why"], where + ".why")
                result.setdefault(module, []).append({"files": patterns(entry["files"], where + ".files"),
                                                      "sources": sources(entry.get("sources"), where + ".sources")})
        return result

    table(review, "the file", ("comment", "licences", "source_notices", "ported_code", "provenance",
                               "embedded_data", "gnu_mentions", "dual_licensed", "cgo_packages"))
    licences = {}
    for name, entry in table(review.get("licences", {}), "licences").items():
        where = "licences." + name
        table(entry, where, ("title", "source"), ("title", "source"))
        text(entry["source"], where + ".source")
        licences[name] = text(entry["title"], where + ".title")
        if "/" in name or "\\" in name or not os.path.isfile(os.path.join(licence_dir, name)):
            die("%s: licence %s is not a file of %s" % (path, name, licence_dir))

    def licence(value, where):
        if value is not None and value not in licences:
            die("%s: %s names licence %r, which \"licences\" does not list" % (path, where, value))
        return value

    notices = {}
    for module, holders in table(review.get("source_notices", {}), "source_notices").items():
        for holder, entry in table(holders, "source_notices." + module).items():
            where = "source_notices.%s.%s" % (module, holder)
            table(entry, where, ("files", "why", "licence"), ("files", "why"))
            key = (module, holder_key(holder))
            if key in notices:
                die("%s: source_notices.%s lists %r and %r, the same holder" % (path, module, notices[key]["holder"],
                                                                                 holder))
            notices[key] = {
                "holder": holder,
                "files": patterns(entry["files"], where + ".files"),
                "why": text(entry["why"], where + ".why"),
                "licence": licence(entry.get("licence"), where + ".licence"),
            }
    ported = {}
    for module, items in table(review.get("ported_code", {}), "ported_code").items():
        if not isinstance(items, list) or not items:
            die("%s: ported_code.%s must be a non-empty list" % (path, module))
        for number, entry in enumerate(items):
            where = "ported_code.%s[%d]" % (module, number)
            table(entry, where, ("what", "files", "sources", "licence"), ("what", "files", "licence"))
            ported.setdefault(module, []).append({
                "what": text(entry["what"], where + ".what"),
                "files": patterns(entry["files"], where + ".files"),
                "sources": sources(entry.get("sources"), where + ".sources"),
                "licence": licence(text(entry["licence"], where + ".licence"), where + ".licence"),
            })
    mentions = {}
    for module, entry in table(review.get("gnu_mentions", {}), "gnu_mentions").items():
        table(entry, "gnu_mentions." + module, ("files", "why"), ("files", "why"))
        text(entry["why"], "gnu_mentions.%s.why" % module)
        mentions[module] = patterns(entry["files"], "gnu_mentions.%s.files" % module)
    dual = {}
    for module, entry in table(review.get("dual_licensed", {}), "dual_licensed").items():
        where = "dual_licensed." + module
        table(entry, where, ("file", "licence", "why"), ("file", "licence", "why"))
        text(entry["why"], where + ".why")
        if module == STD:
            die("%s: %s: the Go distribution is not dual-licensed" % (path, where))
        dual[module] = {"file": text(entry["file"], where + ".file"), "licence": text(entry["licence"],
                                                                                     where + ".licence")}
    cgo = {}
    for package, entry in table(review.get("cgo_packages", {}), "cgo_packages").items():
        table(entry, "cgo_packages." + package, ("why",), ("why",))
        cgo[package] = text(entry["why"], "cgo_packages.%s.why" % package)
    used = {entry["licence"] for entry in notices.values()} | {item["licence"] for items in ported.values()
                                                               for item in items}
    unused = sorted(set(licences) - used)
    if unused:
        die("%s lists licences that nothing refers to: %s" % (path, ", ".join(unused)))
    return {"titles": licences, "notices": notices, "ported": ported, "provenance": entries("provenance", ("sources",)),
            "embedded": entries("embedded_data", ()), "mentions": mentions, "dual": dual, "cgo": cgo}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", required=True, help="repository root")
    parser.add_argument("--review", required=True, help="reviewed notices (JSON)")
    parser.add_argument("--go-license", required=True, help="LICENSE of the Go distribution (GOROOT/LICENSE)")
    parser.add_argument("--go-version", required=True)
    parser.add_argument("--intro", required=True, help="text printed first")
    parser.add_argument("--output", required=True)
    parser.add_argument("deps", nargs="+", help="go list -deps -json output, one file per architecture; "
                        "reviewed entries that nothing uses are reported only when both architectures are given")
    options = parser.parse_args()
    complete = len(options.deps) >= 2

    licence_dir = os.path.dirname(os.path.abspath(options.review))
    review = load_review(options.review, licence_dir)
    licence_titles, notices, ported = review["titles"], review["notices"], review["ported"]
    mentions, dual, cgo = review["mentions"], review["dual"], review["cgo"]
    provenance, embedded = review["provenance"], review["embedded"]
    goroot_src = os.path.join(os.path.dirname(os.path.abspath(options.go_license)), "src")
    go_name = "Go %s" % options.go_version

    # Linked packages, merged across architectures.
    packages = {}
    for path in options.deps:
        for package in json_stream(path):
            module = package.get("Module")
            standard = bool(package.get("Standard"))
            if not standard and (not module or module.get("Main")):
                continue
            if not package.get("Dir") or (not standard and not module.get("Dir")):
                die("linked package %s has no directory (run go mod download)" % package.get("ImportPath"))
            if standard and os.path.commonpath([os.path.normpath(package["Dir"]), goroot_src]) != goroot_src:
                die("standard package %s is not in %s: give the LICENSE of the Go that listed the packages"
                    % (package["ImportPath"], goroot_src))
            entry = packages.setdefault(package["ImportPath"], {
                "import": package["ImportPath"],
                "dir": os.path.normpath(package["Dir"]),
                "standard": standard,
                "module": go_name if standard else "%s@%s" % (module["Path"], module.get("Version", "")),
                "module_path": STD if standard else module["Path"],
                "version": options.go_version if standard else module.get("Version", ""),
                "module_dir": os.path.normpath(goroot_src if standard else module["Dir"]),
                "files": set(),
                "embeds": set(),
                "c": set(),
            })
            for key in COMMENTED_LISTS:
                entry["files"].update(package.get(key) or [])
            for key in C_LISTS:
                entry["c"].update(package.get(key) or [])
            entry["embeds"].update(package.get("EmbedFiles") or [])
            for key in UNREVIEWED_LISTS:
                if package.get(key):
                    die("linked package %s has %s (%s), which tools/engine-notices.py does not read: review "
                        "them and extend the tool" % (package["ImportPath"], key, ", ".join(package[key])))
    third_party = {name: package for name, package in packages.items() if not package["standard"]}
    if not third_party:
        die("go list found no linked module")
    for name, package in sorted(third_party.items()):
        if package["c"] and name not in cgo:
            die("linked package %s compiles C code (%s): read it and the files it includes, then list it in "
                "tools/engine-notices/review.json, cgo_packages" % (name, ", ".join(sorted(package["c"]))))
    modules = {}
    for package in third_party.values():
        modules.setdefault(package["module"], package)
    module_paths = {package["module_path"]: package for package in modules.values()}

    # Licence and notice files, from each package directory and each embedded
    # file up to the module root.
    licences = {}  # path -> module entry
    root_licences = set()

    def collect(directory, package, root):
        for name in sorted(os.listdir(directory)):
            full = os.path.join(directory, name)
            if not LICENCE_WORD.search(name) or name.lower().endswith(SOURCE_SUFFIXES):
                continue
            if os.path.isfile(full):
                licences[full] = package
                if root:
                    root_licences.add(package["module"])
            elif os.path.isdir(full) and not any(inner.endswith(".go") for inner in os.listdir(full)):
                # A LICENSES or THIRD_PARTY_LICENSES directory.
                for inner in sorted(os.listdir(full)):
                    if os.path.isfile(os.path.join(full, inner)) and not inner.lower().endswith(SOURCE_SUFFIXES):
                        licences[os.path.join(full, inner)] = package
                        if root:
                            root_licences.add(package["module"])

    walked = set()
    for package in sorted(third_party.values(), key=lambda item: item["dir"]):
        root = package["module_dir"]
        starts = {package["dir"]} | {os.path.dirname(os.path.normpath(os.path.join(package["dir"], embed)))
                                     for embed in package["embeds"]}
        for directory in sorted(starts):
            if os.path.commonpath([directory, root]) != root:
                die("directory %s is outside its module %s" % (directory, root))
            while (directory, package["module"]) not in walked:
                walked.add((directory, package["module"]))
                collect(directory, package, directory == root)
                if directory == root:
                    break
                directory = os.path.dirname(directory)
    by_module = {}
    for path, package in licences.items():
        by_module.setdefault(package["module"], []).append(path)
    for name in sorted(modules):
        if name not in root_licences:
            die("no licence file at the root of linked module " + name)

    def relative_to(path, package):
        return os.path.relpath(path, package["module_dir"]).replace(os.sep, "/")

    used = set()  # (section, module path, entry, pattern) of the review entries that apply

    def mentioned(module_path, relative):
        hits = matching(relative, mentions.get(module_path, []))
        used.update(("gnu_mentions", module_path, 0, pattern) for pattern in hits)
        return bool(hits)

    # Copyleft licences, judged on the licence files of each directory: the
    # GNU GPL goes with the LGPL only in the directory of an LGPL text.
    lgpl = {}
    dual_terms = {}
    for name, package in sorted(modules.items()):
        module_path = package["module_path"]
        by_dir = {}
        for path in by_module[name]:
            found = gnu_terms(read_text(path), True)
            if found and not mentioned(module_path, relative_to(path, package)):
                by_dir.setdefault(os.path.dirname(path), set()).update(found)
        kinds = {kind for found in by_dir.values() for kind, _ in found}
        if module_path in dual:
            record = dual[module_path]
            path = os.path.normpath(os.path.join(package["module_dir"], record["file"]))
            if path not in by_module[name]:
                die("tools/engine-notices/review.json records %s as used under %s, but %s is not one of its "
                    "licence files" % (name, record["licence"], record["file"]))
            text = read_text(path)
            if gnu_terms(text, True) or not re.search(r"(?i)(?<![A-Za-z0-9])" + re.escape(record["licence"])
                                                       + r"(?![A-Za-z0-9])", text):
                die("tools/engine-notices/review.json records %s as used under %s, which %s does not grant "
                    "without a GNU licence" % (name, record["licence"], record["file"]))
            home = os.path.dirname(path)
            for directory in sorted(set(by_dir) - {home}):
                die("linked module %s carries a GNU licence in %s, outside the directory of %s, its dual licence"
                    % (name, os.path.relpath(directory, package["module_dir"]).replace(os.sep, "/"), record["file"]))
            dual_terms[module_path] = by_dir.get(home, set())
            continue
        for directory, found in sorted(by_dir.items()):
            here = {kind for kind, _ in found}
            if "lgpl" in here:
                versions = {version for kind, version in found if kind == "lgpl"}
                if "3" not in versions or versions - {"3", None}:
                    die("linked module %s is under an LGPL other than version 3: its notice needs a review" % name)
                if "agpl" in here or {version for kind, version in found if kind == "gpl"} - {"3", None}:
                    die("linked module %s carries the GNU LGPL with another GNU licence: review it" % name)
            elif here:
                die("linked module %s carries the GNU GPL or AGPL (%s): it cannot be linked into the engine (record "
                    "a dual licence or a mere mention in tools/engine-notices/review.json)"
                    % (name, os.path.relpath(directory, package["module_dir"]).replace(os.sep, "/")))
        if "lgpl" in kinds:
            lgpl[name] = package
    licensing = read_text(os.path.join(options.root, "LICENSING.md"))
    notices_lines = read_text(os.path.join(options.root, "THIRD_PARTY_NOTICES.md")).splitlines()
    for name, package in sorted(lgpl.items()):
        token = module_token(package["module_path"])
        if not token.search(licensing):
            die("linked module %s is under the GNU LGPL: name it in LICENSING.md" % name)
        version = version_token(package["version"])
        if not any(token.search(line) and version.search(line) for line in notices_lines):
            die("linked module %s is under the GNU LGPL: name it with its version in THIRD_PARTY_NOTICES.md"
                % name)

    def gnu_allowed(package, relative, terms, text):
        # In an LGPL version 3 module, a comment may name the LGPL, and the GPL
        # that the LGPL supplements, but not the GPL alone. In a dual-licensed
        # module, it may name the GNU licences of the dual licence together
        # with the other one ("MIT OR GPL-2.0").
        module_path = package["module_path"]
        if not terms or mentioned(module_path, relative):
            return True
        kinds = {kind for kind, _ in terms}
        if module_path in dual:
            allowed = dual_terms[module_path]
            return all(term in allowed or (term[1] is None and term[0] in {kind for kind, _ in allowed})
                       for term in terms) \
                and bool(re.search(r"(?i)(?<![A-Za-z0-9])" + re.escape(dual[module_path]["licence"])
                                   + r"(?![A-Za-z0-9])", text))
        return package["module"] in lgpl and "lgpl" in kinds and not kinds - {"lgpl", "gpl"} \
            and not {version for _, version in terms} - {"3", None}

    # Copyright holders that the licence files of their module do not name.
    # "(no holder after the year)" in a licence file covers nothing.
    go_holders = {holder_key(holder) for holder in holders_in(read_text(options.go_license).split("\n"))
                  if holder != UNNAMED}
    covered = {}
    for name in modules:
        covered[name] = set(go_holders)
        for path in by_module[name]:
            covered[name] |= {holder_key(holder) for holder in holders_in(read_text(path).split("\n"))
                              if holder != UNNAMED}
    covered[go_name] = go_holders
    found = {}  # (module path, holder key) -> {(module, text): [relative paths]}
    unknown = {}
    gnu_problems = set()
    flagged = {}  # (module, module path, relative path) -> {link: the line that names it}
    binary = {}  # (module, module path, relative path) of embedded files that are not text
    linked_files = {}  # module path -> relative paths of its linked files
    file_links = {}  # (module path, relative path) -> the links of its comments and texts

    def check_gnu(package, relative, lines):
        text = "\n".join(bare(line) for line in lines)
        if not gnu_allowed(package, relative, gnu_terms(text, False), text):
            gnu_problems.add("%s %s" % (package["module"], relative))

    def check_adapted(package, relative, lines):
        file_links.setdefault((package["module_path"], relative), set()).update(
            key for line in lines for key in links(bare(line), emphasis(line)))
        for line, keys in adapted_hits(lines, package["module_path"]):
            named = flagged.setdefault((package["module"], package["module_path"], relative), {})
            for key in keys:
                named.setdefault(key, line)

    for package in sorted(packages.values(), key=lambda item: item["dir"]):
        name, module_path = package["module"], package["module_path"]
        units = []  # (relative path, lines as printed, [forms of the lines to read])
        texts = []  # (relative path, text) of raw strings and embedded text files
        for file in sorted(package["files"]):
            path = os.path.join(package["dir"], file)
            relative = relative_to(path, package)
            linked_files.setdefault(module_path, set()).add(relative)
            raws = []
            for unit in comment_units(read_text(path), file.endswith(".go"), raws):
                read = plain_lines(unit)
                units.append((relative, unit, [unit] + ([read] if read != unit else [])))
                check_gnu(package, relative, unit + read)
                check_adapted(package, relative, unit)
                if read != unit:
                    check_adapted(package, relative, read)
            texts.extend((relative, raw) for raw in raws)
        for file in sorted(package["embeds"]):
            path = os.path.join(package["dir"], file)
            relative = relative_to(path, package)
            linked_files.setdefault(module_path, set()).add(relative)
            if not is_text(path):
                binary[(name, module_path, relative)] = True
                continue
            texts.append((relative, read_text(path)))
        for relative, text in texts:
            lines = text.split("\n")
            readable = plain_lines(lines)
            units.extend((relative,) + unit for unit in text_units(text))
            check_gnu(package, relative, lines + readable)
            check_adapted(package, relative, lines)
            check_adapted(package, relative, readable)
        for relative, printed_unit, forms in units:
            for holder in set(holder for number, form in enumerate(forms)
                              for holder in holders_in(form, True, number > 0)):
                key = holder_key(holder)
                if key in covered[name]:
                    continue
                notice = notices.get((module_path, key))
                hits = matching(relative, notice["files"]) if notice else []
                if not hits:
                    unknown.setdefault("%s in %s" % (holder, name), set()).add(relative)
                    continue
                used.update(("source_notices", module_path, key, pattern) for pattern in hits)
                group = found.setdefault((module_path, key), {}).setdefault((name, "\n".join(printed_unit)), [])
                group.append(relative)
    if gnu_problems:
        for where in sorted(gnu_problems):
            sys.stderr.write("  %s\n" % where)
        die("linked files name a GNU licence: read them, then record them in tools/engine-notices/review.json "
            "(gnu_mentions when the licence does not apply, dual_licensed for a dual licence)")
    if unknown:
        for holder, where in sorted(unknown.items()):
            where = sorted(where)
            sys.stderr.write("  %s: %s%s\n" % (holder, ", ".join(where[:3]),
                                               " and %d more" % (len(where) - 3) if len(where) > 3 else ""))
        die("linked files name copyright holders that neither the Go LICENSE nor a licence file of their "
            "module names: review them and add them to tools/engine-notices/review.json (docs/development.md)")

    unread = []
    for name, module_path, relative in sorted(binary):
        hits = [("embedded", module_path, number, pattern)
                for number, item in enumerate(embedded.get(module_path, []))
                for pattern in matching(relative, item["files"])]
        used.update(hits)
        if not hits:
            unread.append("%s %s" % (name, relative))
    if unread:
        for where in unread:
            sys.stderr.write("  %s\n" % where)
        die("linked modules embed files that are not text, whose notices cannot be read: find their origin and "
            "licence, then record them in tools/engine-notices/review.json (embedded_data, and ported_code when "
            "their licence must be printed)")

    # Each link to another project from a comment that says it adapts code
    # needs an entry whose files match the file and whose sources match the link.
    adapted = []
    for (name, module_path, relative), named in sorted(flagged.items()):
        for key, line in sorted(named.items()):
            hits = [(section, module_path, number, source)
                    for section, items in (("ported", ported.get(module_path, [])),
                                           ("provenance", provenance.get(module_path, [])))
                    for number, item in enumerate(items) if matching(relative, item["files"])
                    for source in item["sources"] if source_matches(key, source)]
            used.update(hits)
            if not hits:
                adapted.append("%s %s: %s\n    %s" % (name, relative, line[:120], key))
    if adapted:
        for where in adapted:
            sys.stderr.write("  %s\n" % where)
        die("linked files say that they adapt code from other projects and link to them: read them and that code, "
            "then record them in tools/engine-notices/review.json, with the link in \"sources\" (ported_code with "
            "its licence, or provenance when no notice is due)")
    linked = set(module_paths) | {STD}
    if complete:
        for (module_path, key), notice in sorted(notices.items()):
            if (module_path, key) not in found:
                warn("tools/engine-notices/review.json lists %r for %s, which no linked file of it names "
                     "without a licence file naming it" % (notice["holder"], module_path))
                continue
            for pattern, _ in notice["files"]:
                if ("source_notices", module_path, key, pattern) not in used:
                    warn("tools/engine-notices/review.json lists %s for %r in %s, which matches no linked file "
                         "that names it" % (pattern, notice["holder"], module_path))
        for section, names in (("ported_code", ported), ("provenance", provenance), ("embedded_data", embedded),
                               ("gnu_mentions", mentions), ("dual_licensed", dual)):
            for module_path in sorted(set(names) - linked):
                warn("tools/engine-notices/review.json lists %s in %s, which is not linked" % (module_path, section))
        for section, label, items_of in (("ported", "ported_code", ported), ("provenance", "provenance", provenance)):
            for module_path, items in sorted(items_of.items()):
                if module_path not in linked:
                    continue
                for number, item in enumerate(items):
                    for pattern, regex in item["files"]:
                        if not any(regex.match(relative) for relative in linked_files.get(module_path, ())):
                            warn("tools/engine-notices/review.json lists %s in %s for %s, which matches no linked "
                                 "file" % (pattern, label, module_path))
                    for source in item["sources"]:
                        files = [relative for relative in linked_files.get(module_path, ())
                                 if matching(relative, item["files"])]
                        if (section, module_path, number, source) not in used \
                                and not any(source_matches(key, source) for relative in files
                                            for key in file_links.get((module_path, relative), ())):
                            warn("tools/engine-notices/review.json lists the source %s in %s for %s, which no "
                                 "linked file of its entry links to" % (source, label, module_path))
        for module_path, items in sorted(embedded.items()):
            for number, item in enumerate(items):
                for pattern, _ in item["files"]:
                    if module_path in linked and ("embedded", module_path, number, pattern) not in used:
                        warn("tools/engine-notices/review.json lists %s in embedded_data for %s, which matches no "
                             "linked embedded file that is not text" % (pattern, module_path))
        for module_path, patterns in sorted(mentions.items()):
            for pattern, _ in patterns:
                if module_path in linked and ("gnu_mentions", module_path, 0, pattern) not in used:
                    warn("tools/engine-notices/review.json lists %s for %s in gnu_mentions, which matches no "
                         "linked file that names a GNU licence" % (pattern, module_path))
        for module_path in sorted(set(dual) & set(dual_terms)):
            if not dual_terms[module_path]:
                warn("tools/engine-notices/review.json records a dual licence for %s, whose licence files name no "
                     "GNU licence" % module_path)
        for package in sorted(set(cgo) - set(third_party)):
            warn("tools/engine-notices/review.json lists %s in cgo_packages, which is not linked" % package)

    def licence_text(name):
        return read_text(os.path.join(licence_dir, name)).rstrip("\n") + "\n"

    temporary = options.output + ".partial"
    with open(temporary, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as out:
        out.write(read_text(options.intro).rstrip("\n") + "\n")
        if lgpl:
            out.write("\nlibfuzeengine.a uses these libraries, which, together with their use, are covered by\n")
            out.write("the GNU Lesser General Public License version 3:\n")
            for name in sorted(lgpl):
                out.write("  %s\n" % name)
            out.write("The licence file of each library, below, carries the GNU LGPL text and any exception to\n")
            out.write("it. GPL-3.0.txt, beside this file, is the GNU General Public License version 3.\n")
        for module_path in sorted(set(dual) & set(module_paths)):
            out.write("\n%s is dual-licensed: FuzeVPN uses it under %s (%s).\n"
                      % (module_paths[module_path]["module"], dual[module_path]["licence"],
                         dual[module_path]["file"]))
        out.write("\n==== %s / LICENSE\n\n" % go_name)
        out.write(read_text(options.go_license))
        for path, package in sorted(licences.items(), key=lambda item: (item[1]["module"],
                                                                        relative_to(item[0], item[1]))):
            out.write("\n==== %s / %s\n\n" % (package["module"], relative_to(path, package)))
            out.write(read_text(path))
        printed = set()
        if found:
            out.write("\n==== Notices in source files\n\n")
            out.write("These linked files carry copyright notices that neither the Go LICENSE nor the licence files\n")
            out.write("of their module, above, name. Each comment is printed as it appears in the file. When it\n")
            out.write("refers to a licence that is not printed with its module, that licence follows the comments\n")
            out.write("that refer to it.\n")
            for (module_path, key) in sorted(found, key=lambda item: (item[0] != STD, item[0],
                                                                      notices[item]["holder"].lower())):
                wrote = False
                for (name, text), files in sorted(found[(module_path, key)].items(),
                                                  key=lambda item: (sorted(item[1])[0], item[0][1])):
                    if (name, text) in printed:
                        continue
                    printed.add((name, text))
                    wrote = True
                    files = sorted(set(files))
                    more = " (and %d more file%s with this notice)" % (len(files) - 1, "s" if len(files) > 2 else "") \
                        if len(files) > 1 else ""
                    out.write("\n==== %s / %s%s\n\n" % (name, files[0], more))
                    out.write(text.rstrip("\n") + "\n")
                licence = notices[(module_path, key)]["licence"]
                if licence and licence not in printed:
                    printed.add(licence)
                    out.write("\n==== Licence: %s\n\n" % licence_titles[licence])
                    out.write(licence_text(licence))
                elif licence and wrote:
                    out.write("\nLicence: %s, printed above.\n" % licence_titles[licence])
        linked_ported = sorted(set(ported) & linked, key=lambda item: (item != STD, item))
        if linked_ported:
            out.write("\n==== Code adapted from other projects\n\n")
            out.write("%s adapt code from other projects, whose licences follow.\n"
                      % ("Go and these linked modules" if STD in linked_ported else "These linked modules"))
            for module_path in linked_ported:
                name = go_name if module_path == STD else module_paths[module_path]["module"]
                for item in ported[module_path]:
                    out.write("\n==== %s: %s\n\n" % (name, item["what"]))
                    if item["licence"] in printed:
                        out.write("Licence: %s, printed above.\n" % licence_titles[item["licence"]])
                        continue
                    printed.add(item["licence"])
                    out.write("Licence: %s\n\n" % licence_titles[item["licence"]])
                    out.write(licence_text(item["licence"]))
    os.replace(temporary, options.output)


if __name__ == "__main__":
    main()
