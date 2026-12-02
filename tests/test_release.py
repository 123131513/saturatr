import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SCRIPTS=ROOT/'scripts'

def load(name):
    spec=importlib.util.spec_from_file_location(name,SCRIPTS/(name+'.py'))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

class ReleaseTests(unittest.TestCase):
    def test_entrypoints(self):
        for p in sorted(SCRIPTS.glob('saturatr_*.py')):
            with self.subTest(p=p.name):
                self.assertEqual(subprocess.run([sys.executable,str(p),'--help'],capture_output=True).returncode,0)
    def test_embedded_scripts(self):
        html=(ROOT/'docs/configurator.html').read_text()
        assets=json.loads(html.split('const assets=',1)[1].split(';const $=',1)[0])
        self.assertEqual(len(assets),6)
        for n,a in assets.items():
            self.assertEqual(base64.b64decode(a['b64']),(SCRIPTS/n).read_bytes())
            self.assertEqual(hashlib.sha256((SCRIPTS/n).read_bytes()).hexdigest(),a['sha256'])
    def test_session_and_downlink_options(self):
        m=load('saturatr_trace_mpshell')
        with tempfile.TemporaryDirectory() as td:
            args=['prog','--output',td,'--skip-mpshell','--fast-session','fast1','--fast-session','fast2','--slow-session','slow1','--downlink',td+'/24M.down']
            with patch.object(sys,'argv',args),patch.object(m,'run_job',return_value=0),patch.object(m,'print_outputs'):
                self.assertEqual(m.main(),0)
            self.assertEqual(m.SESSIONS,('fast1','fast2','slow1'))
            self.assertEqual(m.DOWN,td+'/24M.down')
    def test_existing_manifest_downlink(self):
        m=load('saturatr_trace_mpshell')
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); cfg=root/'config.json'
            cfg.write_text(json.dumps({'if_configs':[{'downlink':'/old/24M.down'},{'downlink':'/old/24M.down'}]}))
            (root/'manifest.json').write_text(json.dumps({'configs':[{'path':str(cfg)}]}))
            with patch.object(sys,'argv',['prog','--validate-only',td,'--skip-mpshell']),patch.object(m,'run_job',return_value=0),patch.object(m,'print_outputs'):
                self.assertEqual(m.main(),0)
            self.assertEqual(m.DOWN,'/old/24M.down')
    def test_wifi_route_selection(self):
        m=load('saturatr_wifi')
        routes=[{'dst':'default','dev':'eth0','gateway':'10.0.0.1'},{'dst':'default','dev':'wlp2s0','gateway':'192.0.2.1','metric':600}]
        interfaces=[{'ifname':'wlp2s0','flags':['UP'],'addr_info':[{'family':'inet','scope':'global','local':'192.0.2.2','prefixlen':24}]}]
        self.assertEqual(m.choose_network(routes,interfaces,'wlp2s0'),('192.0.2.2','192.0.2.1'))
    def test_pty_prompt(self):
        m=load('saturatr_trace_mpshell')
        for s in ('[ mpshell ] user@host:~$ ','<16986921Z/configs/fast-slow-01-high-heterogeneity$ '):
            self.assertTrue(m.interactive_prompt_ready(("Network simulation environment is ready.\nEntering interactive shell\n"+s).encode()))

if __name__=='__main__': unittest.main()
