#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
"""Render existing static EN/pt-BR pages; no network, credentials or deployment.

release.json describes already published downloads. Development changes never
produce download links. Update stable data only from verified release assets;
this renderer does not replace release API/download verification.
"""
import argparse
import hashlib
import html
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


AUTHORIZED_PROJECT_PATHS = {
    'git.securityops.co': '/cristiancmoises/evelin/',
    'github.com': '/cristiancmoises/evelin/',
    'codeberg.org': '/berkeley/evelin/',
}


def validated_public_url(value):
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or parsed.username or parsed.password
            or parsed.port or parsed.query or parsed.fragment
            or not parsed.path.startswith(AUTHORIZED_PROJECT_PATHS.get(parsed.hostname, '\0'))):
        raise ValueError('release URL is outside authorized public project paths')
    return parsed


def public_url(value):
    validated_public_url(value)
    return html.escape(value, quote=True)


def validate_release_manifest(data):
    stable = data['stable']
    if data['schema_version'] != 1 or stable['status'] != 'PUBLISHED':
        raise ValueError('stable downloads require a published release manifest')
    version = stable['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+', version):
        raise ValueError('invalid stable semantic version')
    if stable.get('signing') not in {'SIGNED', 'UNSIGNED'}:
        raise ValueError('invalid stable signing state')

    expected_tag = f'releases/tag/v{version}'
    for key in ('release_url', 'mirror_release_url'):
        parsed = validated_public_url(stable[key])
        prefix = AUTHORIZED_PROJECT_PATHS[parsed.hostname]
        if parsed.path != prefix + expected_tag:
            raise ValueError('release tag URL does not match stable version')

    assets = stable['assets']
    seen = set()
    for asset in assets:
        name = asset['name']
        if name in seen or Path(name).name != name or not name or '\\' in name:
            raise ValueError('unsafe or duplicate asset name')
        seen.add(name)
        parsed = validated_public_url(asset['url'])
        prefix = AUTHORIZED_PROJECT_PATHS[parsed.hostname]
        expected_asset_prefix = prefix + f'releases/download/v{version}/'
        if not parsed.path.startswith(expected_asset_prefix):
            raise ValueError('download does not match published stable version')
        if unquote(parsed.path[len(expected_asset_prefix):]) != name:
            raise ValueError('download asset name does not match displayed asset name')
        if not isinstance(asset['size'], int) or asset['size'] < 0:
            raise ValueError('invalid asset size')
        if asset['sha256'] is not None and not re.fullmatch('[0-9a-f]{64}', asset['sha256']):
            raise ValueError('invalid SHA-256 digest')
    if not assets:
        raise ValueError('published release has no assets')
    return stable, version, assets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=Path(__file__).with_name('release.json'))
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    data = json.loads(args.manifest.read_text())
    stable, version, assets = validate_release_manifest(data)
    signed = stable['signing'] == 'SIGNED'
    checksum_name = 'SHA256SUMS' if signed else f'SHA256SUMS-v{version}'
    checksum = next((asset for asset in assets if asset['name'] == checksum_name), None)
    if checksum is None:
        raise ValueError(f'published release is missing {checksum_name}')
    checksum_link = f'<a href="{public_url(checksum["url"])}"><code>{checksum_name}</code></a>'
    if signed:
        signing_notes = {
            'en': ('Verify the signatures on the checksum file with <code>scripts/multisig-verify.sh</code>, '
                   'your trusted signer policy and public keys.'),
            'pt-br': ('Verifique as assinaturas do arquivo de somas com <code>scripts/multisig-verify.sh</code>, '
                      'a política de signatários e as chaves públicas de sua confiança.'),
        }
    else:
        signing_notes = {
            'en': ('This release is unsigned. The checksums detect changes to downloaded files. '
                   'Authenticating the publisher requires a trusted signature.'),
            'pt-br': ('O lançamento não tem assinatura. As somas detectam alterações nos arquivos baixados. '
                      'A autenticação do publicador exige uma assinatura confiável.'),
        }
    args.out.mkdir(parents=True, exist_ok=True)
    rendered = {}
    for lang, filename in [('en', 'index.html'), ('pt-br', 'pt-br.html')]:
        development = ''
        upcoming = data.get('development')
        if upcoming:
            if upcoming['status'] != 'UNRELEASED' or not re.fullmatch(r'\d+\.\d+\.\d+', upcoming['version']):
                raise ValueError('development section must be explicitly unreleased')
            v = upcoming['version']
            if lang == 'en':
                title = f'In development: Evelin {v}'
                note = f'These changes are being tested. Version {v} is not released or available for download. The published version below remains {version}.'
                scope = '21 workspace crates in development. No kernel implementation or distribution acceptance is claimed. Loopback benchmarks do not establish a general performance improvement.'
            else:
                title = f'Em desenvolvimento: Evelin {v}'
                note = f'Estas mudanças estão em teste. A versão {v} não foi lançada e não está disponível para download. A versão publicada abaixo continua sendo {version}.'
                scope = '21 crates no workspace em desenvolvimento. Não há alegação de implementação de kernel ou aceitação em distribuições. Benchmarks loopback não comprovam ganho geral de desempenho.'
            cards = ''.join(f'<article class="card"><h3>{html.escape(title)}</h3><p>{html.escape(body)}</p></article>' for title, body in upcoming['changes'][lang])
            development = f'<section id="development"><div class="wrap"><div class="section-head"><h2>{title}</h2><p>{note}</p></div><div class="grid-4">{cards}</div><div class="callout">{scope}</div></div></section>'
        labels = ('Published downloads', 'File', 'Bytes', 'SHA-256 (see checksum file)') if lang == 'en' else ('Downloads publicados', 'Arquivo', 'Bytes', 'SHA-256 (consulte o arquivo de checksums)')
        rows = ''.join(f'<tr><td><a href="{public_url(a["url"])}">{html.escape(a["name"])}</a></td><td>{a["size"]:,}</td><td><code>{a["sha256"] or "—"}</code></td></tr>' for a in assets)
        table = f'<div class="wrap"><h3>{labels[0]} · v{version}</h3><div class="table-wrap" tabindex="0" role="region" aria-label="{labels[0]}"><table><thead><tr><th scope="col">{labels[1]}</th><th scope="col">{labels[2]}</th><th scope="col">{labels[3]}</th></tr></thead><tbody>{rows}</tbody></table></div></div>'
        template = (Path(__file__).parent / 'templates' / filename).read_text()
        page = template.replace('@@STABLE_VERSION@@', version).replace('@@DEVELOPMENT_SECTION@@', development).replace('@@DOWNLOAD_TABLE@@', table)
        page = page.replace('@@CHECKSUM_LINK@@', checksum_link).replace('@@SIGNING_NOTE@@', signing_notes[lang])
        if '@@' in page:
            raise ValueError('unresolved template token')
        (args.out / filename).write_text(page)
        rendered[filename] = {'sha256': hashlib.sha256(page.encode()).hexdigest(), 'bytes': len(page.encode())}
    # Same data served alongside the static pages; no client-side JavaScript.
    (args.out / 'release.json').write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'pages': rendered, 'stable': version, 'deployment_performed': False}))


if __name__ == '__main__':
    main()
