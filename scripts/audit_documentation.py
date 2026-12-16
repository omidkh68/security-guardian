#!/usr/bin/env python3
"""Read-only inventory and bounded Markdown link/fence audit for human docs."""
import argparse
import json
import posixpath
import re
import subprocess
import unicodedata
from urllib.parse import unquote, urlsplit

from validate_package import ROOT, is_human_documentation

FENCE=re.compile(r'^ {0,3}(`{3,}|~{3,})(.*)$')
LINK=re.compile(r'(?<!!)\]\((<[^>\n]+>|[^\s()]+)(?:\s+["\'][^\n]*["\'])?\)')


ATX=re.compile(r'^ {0,3}#{1,6}[ \t]+(.+?)\s*$')
CUSTOM_ANCHOR=re.compile(r'<(?:a\b[^>]*\b(?:id|name)|[a-z][^>]*\bid)\s*=',re.I)


def heading_anchors(text):
    """Approximate plain ATX heading anchors, excluding fenced examples.

    A None result means custom HTML anchors were found and this document
    cannot be assessed by the bounded heading model.
    """
    if CUSTOM_ANCHOR.search(text):
        return None
    fence=None
    used=set()
    for line in text.splitlines():
        match=FENCE.match(line)
        if fence:
            if match and match[1][0]==fence[0] and len(match[1])>=fence[1] and not match[2].strip():
                fence=None
            continue
        if match:
            fence=(match[1][0],len(match[1]))
            continue
        header=ATX.match(line)
        if not header:
            continue
        heading=re.sub(r'\s+#+\s*$','',header[1]).strip().lower()
        # Complex headings are deliberately not interpreted.
        if re.search(r'[<>\[\]\\]',heading):
            return None
        # Emoji presentation/ideographic variation selectors are not heading text.
        # Preserve ordinary combining marks, including those in Persian text.
        slug=''.join('-' if c.isspace() else c for c in heading
                     if not (0xFE00<=ord(c)<=0xFE0F or 0xE0100<=ord(c)<=0xE01EF)
                     and (c.isspace() or c in '-_' or unicodedata.category(c)[0] in 'LMN'))
        if not slug:
            continue
        candidate=slug
        counter=1
        while candidate in used:
            candidate=slug+'-'+str(counter)
            counter+=1
        used.add(candidate)
    return used


LITERAL_ANCHOR=re.compile(r"""^ {0,3}<a[ \t]+id=(["'])([A-Za-z0-9][A-Za-z0-9_-]*)\1[ \t]*></a>[ \t]*$""")


def literal_anchors(text):
    """Recognize unique standalone empty HTML anchors, not arbitrary HTML."""
    fence=None
    in_comment=False
    seen=set()
    duplicates=set()
    for line in text.splitlines():
        match=FENCE.match(line)
        if fence:
            if match and match[1][0]==fence[0] and len(match[1])>=fence[1] and not match[2].strip():
                fence=None
            continue
        if in_comment:
            if '-->' in line:in_comment=False
            continue
        if '<!--' in line:
            in_comment='-->' not in line.split('<!--',1)[1]
            continue
        if match:
            fence=(match[1][0],len(match[1]))
            continue
        anchor=LITERAL_ANCHOR.fullmatch(line)
        if anchor:
            ident=anchor[2]
            if ident in seen:duplicates.add(ident)
            seen.add(ident)
    return seen-duplicates


def inspect(path,text,tracked,anchors=None,literal=None):
    problems=[]
    links=mermaid=anchors_checked=anchors_unassessed=literal_matches=0
    anchor_candidates=[]
    anchor_unassessed_details=[]
    fence=None
    mermaid_lines=0
    for n,line in enumerate(text.splitlines(),1):
        match=FENCE.match(line)
        if fence:
            if match and match[1][0]==fence[0] and len(match[1])>=fence[1] and not match[2].strip():
                if fence[2]=='mermaid' and not mermaid_lines:
                    problems.append({'line':n,'kind':'EMPTY_MERMAID'})
                fence=None
            elif line.strip():
                mermaid_lines+=1
            continue
        if match:
            language=match[2].strip().lower()
            fence=(match[1][0],len(match[1]),language)
            mermaid_lines=0
            mermaid+=language=='mermaid'
            continue
        # Ignore inline code examples; audit simple Markdown link targets.
        line=re.sub(r'`[^`]*`','',line)
        for match in LINK.finditer(line):
            dest=match[1].strip('<>')
            try:
                url=urlsplit(dest)
            except ValueError:
                problems.append({'line':n,'kind':'INVALID_LINK','target':dest})
                continue
            if url.scheme or url.netloc:
                continue
            if url.fragment and anchors is not None:
                target=(posixpath.normpath(posixpath.join(posixpath.dirname(path),unquote(url.path)))
                        if url.path else path)
                known=anchors.get(target)
                fragment=unquote(url.fragment)
                if literal is not None and fragment in literal.get(target,set()):
                    anchors_checked+=1
                    literal_matches+=1
                elif known is None:
                    anchors_unassessed+=1
                    anchor_unassessed_details.append({'line':n,'target':dest,
                        'reason':'COMPLEX_OR_CUSTOM_HEADING' if target in anchors else 'TARGET_OUTSIDE_HEADING_MODEL'})
                else:
                    anchors_checked+=1
                    if unquote(url.fragment) not in known:
                        anchor_candidates.append({'line':n,'kind':'POSSIBLE_MISSING_HEADING_ANCHOR','target':dest})
            if not url.path:
                continue
            links+=1
            target=posixpath.normpath(posixpath.join(posixpath.dirname(path),unquote(url.path)))
            if target.startswith('/') or target=='..' or target.startswith('../'):
                problems.append({'line':n,'kind':'OUTSIDE_REPOSITORY','target':dest})
            elif target not in tracked and not any(p.startswith(target.rstrip('/')+'/') for p in tracked):
                problems.append({'line':n,'kind':'MISSING_LOCAL_TARGET','target':dest})
    if fence:
        problems.append({'line':len(text.splitlines()),'kind':'UNCLOSED_FENCE'})
    return {'local_links_checked':links,'mermaid_blocks':mermaid,'problems':problems,
            'markdown_anchors_checked':anchors_checked,'markdown_anchors_unassessed':anchors_unassessed,
            'literal_anchors_matched':literal_matches,
            'anchor_review_candidates':anchor_candidates,
            'anchor_unassessed_details':anchor_unassessed_details}


COMMAND_FENCE_LANGUAGES={
    'bash':'shell','sh':'shell','shell':'shell','zsh':'shell',
    'shell-session':'console','console':'console','terminal':'console',
    'powershell':'powershell','pwsh':'powershell','ps1':'powershell',
    'cmd':'cmd','bat':'cmd','batch':'cmd'
}


def command_fences(text):
    """Collect labeled command blocks for literal comparison only; never execute."""
    fence=None
    blocks=[]
    lines=[]
    for line in text.splitlines():
        match=FENCE.match(line)
        if fence:
            if match and match[1][0]==fence[0] and len(match[1])>=fence[1] and not match[2].strip():
                if fence[2] is not None:blocks.append((fence[2],tuple(lines)))
                fence=None
                lines=[]
            elif fence[2] is not None:
                lines.append(line)
            continue
        if match:
            info=match[2].strip().lower().split()
            language=COMMAND_FENCE_LANGUAGES.get(info[0]) if info else None
            fence=(match[1][0],len(match[1]),language)
    return blocks


def command_pair_review(texts,pairs):
    """Report counts and mismatched positions, never the command text or hashes."""
    reviewed=[]
    for en in sorted(pairs):
        fa=en[:-3]+'-FA.md'
        left=command_fences(texts[en])
        right=command_fences(texts[fa])
        if not left and not right:
            continue
        mismatches=[i+1 for i in range(max(len(left),len(right)))
                    if i>=len(left) or i>=len(right) or left[i]!=right[i]]
        reviewed.append({'english_document':en,'persian_document':fa,
                         'english_blocks':len(left),'persian_blocks':len(right),
                         'literal_match':not mismatches,'review_positions':mismatches})
    return reviewed


REFERENCE_DEF=re.compile(r'^ {0,3}\[([^\[\]\n]+)\]:[ \t]*(<[^>\n]+>|[^\s]+)(?:[ \t]+["\'][^\n]*["\'])?[ \t]*$')
REFERENCE_USE=re.compile(r'(?<!!)\[([^\[\]\n]+)\]\[([^\[\]\n]*)\]')


def prose_lines(text):
    """Yield lines outside fenced blocks and HTML comments, with inline code removed."""
    fence=None
    in_comment=False
    for n,line in enumerate(text.splitlines(),1):
        match=FENCE.match(line)
        if fence:
            if match and match[1][0]==fence[0] and len(match[1])>=fence[1] and not match[2].strip():
                fence=None
            continue
        if in_comment:
            if '-->' in line:in_comment=False
            continue
        if '<!--' in line:
            in_comment='-->' not in line.split('<!--',1)[1]
            continue
        if match:
            fence=(match[1][0],len(match[1]))
            continue
        yield n,re.sub(r'\x60[^\x60]*\x60','',line)


def reference_review(path,text,tracked):
    """Bounded explicit/collapsed references and external-link inventory; no requests."""
    definitions={}
    uses=[]
    candidates=[]
    external_inline=external_defs=local_defs=reference_uses=0
    def label(value):
        return ' '.join(value.split()).casefold()
    for n,line in prose_lines(text):
        match=REFERENCE_DEF.fullmatch(line)
        if match:
            ident=label(match[1])
            if ident in definitions:
                candidates.append({'line':n,'kind':'DUPLICATE_REFERENCE_DEFINITION'})
                continue
            dest=match[2].strip('<>')
            definitions[ident]=(n,dest)
            continue
        uses.extend((n,label(m[2] or m[1])) for m in REFERENCE_USE.finditer(line))
        for m in LINK.finditer(line):
            try:
                if urlsplit(m[1].strip('<>')).scheme.lower() in ('http','https'):external_inline+=1
            except ValueError:
                pass
    for n,ident in uses:
        reference_uses+=1
        if ident not in definitions:
            candidates.append({'line':n,'kind':'UNRESOLVED_SIMPLE_REFERENCE'})
    for n,dest in definitions.values():
        try:
            url=urlsplit(dest)
        except ValueError:
            candidates.append({'line':n,'kind':'INVALID_REFERENCE_DESTINATION'})
            continue
        if url.scheme.lower() in ('http','https'):
            external_defs+=1
            if not url.hostname:
                candidates.append({'line':n,'kind':'HTTP_REFERENCE_WITHOUT_HOST'})
            continue
        if url.scheme or url.netloc or not url.path:
            continue
        local_defs+=1
        target=posixpath.normpath(posixpath.join(posixpath.dirname(path),unquote(url.path)))
        if target.startswith('/') or target=='..' or target.startswith('../'):
            candidates.append({'line':n,'kind':'REFERENCE_OUTSIDE_REPOSITORY'})
        elif target not in tracked and not any(p.startswith(target.rstrip('/')+'/') for p in tracked):
            candidates.append({'line':n,'kind':'POSSIBLE_MISSING_REFERENCE_TARGET'})
    return {'reference_definitions':len(definitions),'simple_reference_uses':reference_uses,
            'local_reference_targets_checked':local_defs,'external_http_inline_occurrences':external_inline,
            'external_http_reference_definitions':external_defs,'reference_review_candidates':candidates}


def audit(root,tracked):
    docs=sorted(p for p in tracked if p.endswith('.md') and is_human_documentation(p))
    en={p for p in docs if not p.endswith('-FA.md')}
    fa={p[:-6]+'.md' for p in docs if p.endswith('-FA.md')}
    texts={p:(root/p).read_text(encoding='utf-8') for p in docs}
    anchors={p:heading_anchors(text) for p,text in texts.items()}
    literal={p:literal_anchors(text) for p,text in texts.items()}
    results={p:inspect(p,text,tracked,anchors,literal) for p,text in texts.items()}
    command_reviews=command_pair_review(texts,en&fa)
    reference_reviews={p:reference_review(p,text,tracked) for p,text in texts.items()}
    return {'schema_version':1,'kind':'DOCUMENTATION_INVENTORY_AUDIT',
            'documents':len(docs),'english':len(en),'persian':len(fa),
            'pairs':len(en&fa),'missing_persian':sorted(en-fa),'orphan_persian':sorted(fa-en),
            'command_fence_pairs_reviewed':len(command_reviews),
            'command_fence_pairs_literal_match':sum(x['literal_match'] for x in command_reviews),
            'command_fence_pair_reviews':command_reviews,
            **{k:sum(x[k] for x in reference_reviews.values()) for k in
               ('reference_definitions','simple_reference_uses','local_reference_targets_checked','external_http_inline_occurrences','external_http_reference_definitions')},
            'reference_review_candidates':[{'document':p,**q} for p,x in reference_reviews.items() for q in x['reference_review_candidates']],
            'local_links_checked':sum(x['local_links_checked'] for x in results.values()),
            'mermaid_blocks':sum(x['mermaid_blocks'] for x in results.values()),
            'markdown_anchors_checked':sum(x['markdown_anchors_checked'] for x in results.values()),
            'markdown_anchors_unassessed':sum(x['markdown_anchors_unassessed'] for x in results.values()),
            'literal_anchors_matched':sum(x['literal_anchors_matched'] for x in results.values()),
            'anchor_review_candidates':[{'document':p,**q} for p,x in results.items() for q in x['anchor_review_candidates']],
            'anchor_unassessed_details':[{'document':p,**q} for p,x in results.items() for q in x['anchor_unassessed_details']],
            'problems':[{'document':p,**q} for p,x in results.items() for q in x['problems']],
            'limitations':['Simple inline relative link targets plus report-only bounded explicit/collapsed reference definitions and uses; shortcut references, reference fragments and arbitrary HTML links need separate review. HTTP(S) counts are inventory only; no requests or availability validation.',
                           'Heading anchors: report-only approximate ATX model and exact unique standalone empty HTML id anchors; arbitrary HTML, duplicate ids, complex headings, non-human documents and unsupported Markdown may need manual review. Candidates do not change the existing structural gate.',
                           'Labeled command fences: report-only literal ordered comparison, not execution, syntax, safety or semantic equivalence; inline and unlabeled commands are not assessed. Reports contain counts and positions only.',
                           'Mermaid fence presence and closure only; syntax, rendering and translation fidelity require separate review.',
                           'Optional structural gate only; no automatic edits or release certification.']}


def structural_ok(report):
    """Fail closed on detected structural defects, not unassessed semantics."""
    return (report['documents'] > 0 and report['pairs'] > 0
            and not report['missing_persian'] and not report['orphan_persian']
            and not report['problems'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-clean', action='store_true',
                        help='Fail on detected local-target, fence or pair defects')
    args = parser.parse_args()
    tracked=set(subprocess.check_output(['git','-C',str(ROOT),'ls-files','-z']).decode('utf-8').split('\0'))-{''}
    report=audit(ROOT,tracked)
    report['commit']=subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip()
    print(json.dumps(report,ensure_ascii=False,indent=2,sort_keys=True))
    if args.require_clean and not structural_ok(report):
        raise SystemExit(1)


if __name__=='__main__':
    main()
