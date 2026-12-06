import json
import re
import unittest
from pathlib import Path


class ContractTests(unittest.TestCase):
    def test_contract_routes(self):
        contract = json.loads(Path('spec/openapi.json').read_text(encoding='utf-8'))
        self.assertEqual(contract['openapi'], '3.1.0')
        self.assertEqual(sum(len(ops) for ops in contract['paths'].values()), 50)
        for path, ops in contract['paths'].items():
            for op in ops.values():
                self.assertTrue('200' in op['responses'] or '303' in op['responses'])
                if path in ('/healthz','/readyz'):
                    self.assertEqual(op['security'],[])
                    self.assertIn('503', op['responses'])
                else:
                    self.assertIn('401', op['responses'])
        for ref in re.findall(r'"\$ref":\s*"#/components/schemas/([^"/]+)"', json.dumps(contract)):
            self.assertIn(ref, contract['components']['schemas'])

    def test_gateway_contract(self):
        gateway=json.loads(Path('spec/gateway-openapi.json').read_text(encoding='utf-8'))
        self.assertEqual(sum(len(ops) for ops in gateway['paths'].values()),3)
        self.assertEqual(gateway['components']['securitySchemes'],{'mutualTLS':{'type':'mutualTLS'}})
        for methods in gateway['paths'].values():
            for op in methods.values():
                self.assertEqual(op['security'],[{'mutualTLS':[]}])
        self.assertEqual(gateway['components']['schemas']['Event']['properties']['schema_version']['enum'],[1,2])

    def test_traceability_complete_and_honest(self):
        spec = json.loads(Path('spec/requirements-r2.json').read_text(encoding='utf-8'))
        coverage = json.loads(Path('docs/acceptance/coverage.json').read_text(encoding='utf-8'))
        expected = {r['id'] for section in ['functional_requirements','nonfunctional_requirements'] for r in spec[section]}
        self.assertEqual(len(expected), 619)
        self.assertEqual(expected, {r['id'] for r in coverage['requirements']})
        self.assertFalse(coverage['full_rfp_accepted'])
        tests = '\n'.join(p.read_text(encoding='utf-8') for p in Path('tests').glob('test_*.py'))
        for req in coverage['requirements']:
            for test in req['tests']:
                self.assertIn('def '+test+'(', tests)


if __name__ == '__main__':
    unittest.main()
