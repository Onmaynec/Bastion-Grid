"""Read a literal version, without importing repository application code into release tooling."""
import ast
import json
import tomllib
import os
import re
from pathlib import Path


def version_tag():
    module = ast.parse(Path('bastion/__init__.py').read_text(encoding='utf-8'))
    versions = [ast.literal_eval(node.value) for node in module.body
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '__version__'
                                                        for t in node.targets)]
    if len(versions) != 1 or not isinstance(versions[0], str) or not re.fullmatch(r'\d+\.\d+\.\d+', versions[0]):
        raise ValueError('A single numeric semantic version is required')
    return 'v'+versions[0]


def validate_release():
    tag = version_tag()
    version = tag[1:]
    expected = {
        'pyproject.toml': tomllib.loads(Path('pyproject.toml').read_text(encoding='utf-8'))['project']['version'],
        'spec/gateway-openapi.json': json.loads(Path('spec/gateway-openapi.json').read_text(encoding='utf-8'))['info']['version'],
        'spec/openapi.json': json.loads(Path('spec/openapi.json').read_text(encoding='utf-8'))['info']['version'],
        'docs/acceptance/coverage.json': json.loads(Path('docs/acceptance/coverage.json').read_text(encoding='utf-8'))['release'],
    }
    for path, actual in expected.items():
        if actual != version:
            raise ValueError(f'Несогласованная версия в {path}: {actual}, требуется {version}')
    markers = {
        'README.md': f'Текущая версия: {version}',
        'SECURITY.md': f'Версия {version}',
        'CHANGELOG.md': f'## {version} —',
        'bastion/web/index.html': f'Локальная поставка {version}',
        'docs/acceptance/RELEASE_NOTES.md': f'BASTION GRID {version}',
        'docs/acceptance/TRACEABILITY.md': f'Матрица реализации {version}',
        f'docs/acceptance/REPORT-{version}.md': f'Проверка версии {version}',
    }
    for filename, marker in markers.items():
        if marker not in Path(filename).read_text(encoding='utf-8'):
            raise ValueError(f'Несогласованная версия в {filename}')
    return tag


if __name__ == '__main__':
    tag = validate_release()
    if output_path := os.environ.get('GITHUB_OUTPUT'):
        with open(output_path, 'a', encoding='utf-8', newline='\n') as output:
            output.write('tag='+tag+'\n')
    print(tag)
