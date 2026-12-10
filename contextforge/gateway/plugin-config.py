"""Package the upstream plugin catalog without activating sample policies."""
from pathlib import Path
import yaml

config = yaml.safe_load(Path('/app/plugins/config.yaml').read_text())
assert config.get('plugins'), 'Expected the pinned upstream plugin catalog'
for plugin in config['plugins']:
    plugin['mode'] = 'disabled'
config['plugin_settings']['fail_on_plugin_error'] = True
config['plugin_settings']['plugin_timeout'] = 45
config['plugins'].append({'name':'EdgeZFinancePolicy','kind':'mcpgateway.edgez_finance_policy.FinancePolicyPlugin','version':'3.0.0','description':'Read-only finance rules and masking with optional LLM approval at an administrator-configured endpoint','author':'EdgeZ','hooks':['tool_pre_invoke','tool_post_invoke'],'mode':'enforce','priority':1,'config':{}})
Path('/app/edgez-plugins.yaml').write_text(yaml.safe_dump(config, sort_keys=False))
