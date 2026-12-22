"""Run the SD package's pinned Microsoft MakeCat/CDF with a generous cold-prefix deadline."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from catalog_trial import verify
from stage_catalog_tools import RUNTIME_ROOT, TOOL_ROOT, verified_inputs


def generate(inf, image, output, *, definition):
    verified_inputs()
    output.mkdir()
    for path in (inf, image):
        shutil.copyfile(path,output/path.name)
    with tempfile.TemporaryDirectory(prefix='mocha-touch-makecat-') as tmp:
        work = Path(tmp)
        kit = work/'kit'; kit.mkdir()
        for path in (TOOL_ROOT/'x64').iterdir():
            (kit/path.name).symlink_to(path)
        for name in ('crypt32.dll','msasn1.dll'):
            (kit/name).symlink_to(RUNTIME_ROOT/name)
        data = work/'data'; (data/'applications').mkdir(parents=True)
        env = dict(os.environ,WINEPREFIX=str(work/'wine'),WINEARCH='win64',WINEDEBUG='-all',
                   WINEESYNC='0',WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=',
                   XDG_DATA_HOME=str(data),XDG_CONFIG_HOME=str(work/'config'),XDG_CACHE_HOME=str(work/'cache'))
        def execute(command, cwd, timeout):
            with tempfile.TemporaryFile() as log:
                proc = subprocess.run(command,env=env,cwd=cwd,stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
                if proc.returncode:
                    log.seek(0)
                    raise ValueError(f'{command[1]} exit {proc.returncode}: '+log.read().decode(errors='replace')[-2400:])
        try:
            execute(['wine','cmd','/d','/c','exit /b 0'],work,600)
            env['WINEDLLOVERRIDES'] += ';wintrust,crypt32,msasn1,appxsip,appxpackaging,msisip=n'
            # The WDK records case-sensitive filenames as supplied in the known CDF.
            package = work/'package'; package.mkdir()
            for path in (inf,image): shutil.copyfile(path,package/path.name)
            cdf = package/'package.cdf'
            cdf.write_bytes(definition.read_text('ascii').replace(chr(10),chr(13)+chr(10)).encode('ascii'))
            execute(['wine',str(kit/'makecat.exe'),'-v','-r','-o','members.txt','Z:'+str(cdf).replace('/',chr(92))],package,120)
            members = verify(package,stem=definition.stem)
            named = {n:v.lower() for n,v in (line.split(' - ',1) for line in (package/'members.txt').read_text().splitlines())}
            if named != members: raise ValueError('Microsoft MakeCat named digests do not match independent SIP hashes')
            cat = definition.stem+'.cat'; shutil.copyfile(package/cat, output/cat)
            return members
        finally:
            subprocess.run(['wineserver','-k'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
