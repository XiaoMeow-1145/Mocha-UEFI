"""Driver-package discovery and the disk layout used by Windows SetupAPI."""
import csv
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re


def safe_path(name):
    """Package members must have one unambiguous Windows-relative spelling."""
    parts = name.replace('\\', '/').split('/')
    for p in parts:
        if not p or p in ('.','..') or p.endswith((' ','.')) or re.search(r'[\x00-\x1f<>:"|?*]',p):
            raise ValueError('Invalid Windows package path: '+name)
        if re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?',p,re.I):
            raise ValueError('Reserved Windows filename: '+name)
    return '/'.join(parts)


def inf_sections(text):
    sections = {}
    section = ''
    continued = ''
    for line in text.splitlines():
        # Semicolons inside quoted INF values are data.
        line = re.split(r';(?=(?:[^"]*"[^"]*")*[^"]*$)',line,1)[0].strip()
        if not line:
            continue
        line = continued + line
        if line.endswith('\\'):
            continued = line[:-1]
            continue
        continued = ''
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].strip().casefold()
        else:
            sections.setdefault(section,[]).append(line)
    return sections


def assignments(lines):
    return {key.strip().casefold():val.strip() for line in lines for key,sep,val in [line.partition('=')] if sep}


def inf_text(data):
    encoding = 'utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig' if data.startswith(b'\xef\xbb\xbf') else 'cp1252'
    return data.decode(encoding),encoding


def inf_metadata(name,data):
    """Record ARM32 model matches and the directives useful when checking PnP."""
    sections = inf_sections(inf_text(data)[0])
    version = assignments(sections['version'])
    strings = assignments(sections.get('strings',[]))
    def expand(v):
        return re.sub(r'%([^%]+)%',lambda m:strings.get(m[1].casefold(),m[0]).strip('"'),v.strip().strip('"'))
    def split(v):
        return [expand(s) for s in next(csv.reader([v],skipinitialspace=True))]
    models = []
    for v in assignments(sections.get('manufacturer',[])).values():
        base,*platforms = split(v)
        names = [base] if not platforms else [base+'.'+p for p in platforms if p.lower().split('.')[0] in ('ntarm','nt')]
        for section in names:
            for row in sections.get(section.casefold(),[]):
                device,sep,value = row.partition('=')
                if sep:
                    install,*ids = split(value)
                    models.append({'section':section,'device':expand(device),'install':install,'ids':ids})
    if 'manufacturer' in sections and not models:
        raise ValueError('No applicable ARM32 manufacturer model in '+name)
    services,interfaces,includes,needs = {},set(),set(),set()
    for section,rows in sections.items():
        if any(p.startswith(('ntamd64','ntarm64','ntx86','ntia64')) for p in section.split('.')):
            continue
        for row in rows:
            k,sep,v = row.partition('=')
            if not sep:
                continue
            key = k.strip().casefold()
            if key not in ('addservice','addinterface','include','needs'):
                continue
            values = split(v)
            if key=='addservice' and len(values)>2:
                spec = assignments(sections.get(values[2].casefold(),[]))
                services[values[0]] = {k:expand(spec[k]) for k in ('servicebinary','servicetype','starttype','loadordergroup') if k in spec}
            elif key=='addinterface' and values:
                interfaces.add(','.join(values[:2]))
            elif key=='include':
                includes.update(values)
            elif key=='needs':
                needs.update(values)
    return {'class':version.get('class'),'class_guid':expand(version.get('classguid','')),'provider':expand(version.get('provider','')),
            'driver_ver':version.get('driverver'),'models':models,'services':services,'interfaces':sorted(interfaces),
            'includes':sorted(includes),'needs':sorted(needs)}


def parse_inf(name, data, files):
    text,encoding = inf_text(data)
    sections = inf_sections(text)
    version = assignments(sections.get('version',[]))
    if version.get('signature','').strip('"').lower() != '$windows nt$':
        raise ValueError('Expected a Windows NT [Version] section: '+name)
    strings = assignments(sections.get('strings',[]))
    def expand(value):
        return re.sub(r'%([^%]+)%',lambda m:strings.get(m[1].casefold(),m[0]).strip('"'),value.strip().strip('"'))
    def cols(line):
        return [expand(s.strip()) for s in next(csv.reader([line],skipinitialspace=True))]
    def platform(section):
        return not any(part.startswith(('ntamd64','ntarm64','ntx86','ntia64')) or part in ('amd64','arm64','x86','ia64') for part in section.split('.'))
    catalog = next((expand(version[k]) for k in ('catalogfile.ntarm','catalogfile.nt','catalogfile') if k in version),None)
    if catalog is None and any(k.startswith('catalogfile.') for k in version):
        raise ValueError('No ARM32 catalog declaration in '+name)
    if catalog is not None and (safe_path(catalog) != catalog or '/' in catalog or not catalog.casefold().endswith('.cat')):
        raise ValueError('Invalid CatalogFile in '+name)
    index = {p.casefold():p for p in files}
    def resolve(path):
        rel = safe_path(path)
        if rel.casefold() not in index:
            raise ValueError(f'{name} needs missing package file {rel}')
        return index[rel.casefold()]
    disks = {}
    sources = {}
    for postfix in ('','.arm'):
        disks.update(assignments(sections.get('sourcedisksnames'+postfix,[])))
        sources.update(assignments(sections.get('sourcedisksfiles'+postfix,[])))
    by_name = {}
    for filename,value in sources.items():
        fields = cols(value)
        disk = cols(disks[fields[0].casefold()]) if fields and fields[0].casefold() in disks else []
        base = disk[3].strip('\\/') if len(disk)>3 else ''
        sub = fields[1].strip('\\/') if len(fields)>1 else ''
        filename = expand(filename)
        by_name[filename.casefold()] = resolve('/'.join(p for p in (base,sub,filename) if p))
    required = {name,*by_name.values()}
    for section,lines in sections.items():
        if not platform(section):
            continue
        for line in lines:
            k,sep,v = line.partition('=')
            if not sep or k.strip().casefold() != 'copyfiles':
                continue
            for term in cols(v):
                if term.startswith('@'):
                    copied = [term[1:]]
                else:
                    copied = []
                    for row in sections.get(term.casefold(),[]):
                        fields = cols(row)
                        copied.append((fields[1] if len(fields)>1 and fields[1] else fields[0]))
                for f in copied:
                    required.add(by_name[f.casefold()] if f.casefold() in by_name else resolve(f))
    if catalog is None:
        catalog = str(PurePosixPath(name).with_suffix('.cat'))
        newline = '\r\n' if '\r\n' in text else '\n'
        text,count = re.subn(r'(?im)^(\s*\[version\][^\r\n]*)',lambda match: match[0]+newline+'CatalogFile.NTarm='+catalog,text,count=1)
        if count != 1:
            raise ValueError('Cannot insert catalog declaration in '+name)
        data = (b'\xfe\xff'+text.encode('utf-16-be')) if data.startswith(b'\xfe\xff') else text.encode(encoding)
    return catalog,data,sorted(required)


@dataclass
class Package:
    folder: str
    files: dict
    input_sha256: dict
    catalogs: dict
    updated_inf: list


def load_packages(root, order=()):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Input must be a directory')
    all_files = []
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('Symlink in package inputs: '+str(path))
        if path.is_file():
            all_files.append(path)
        elif not path.is_dir():
            raise ValueError('Nonregular package input: '+str(path))
    folders = sorted({p.parent for p in all_files if p.suffix.casefold()=='.inf'})
    if order:
        selected = [root / safe_path(p) if p!='.' else root for p in order]
        if len(set(selected)) != len(selected) or set(selected) != set(folders):
            raise ValueError('--package must list each INF directory exactly once')
        folders = selected
    if not folders:
        raise ValueError('No driver INF supplied in '+str(root))
    packages = []
    for folder in folders:
        files = {}
        for path in all_files:
            owner = next((p for p in path.parents if p in folders),None)
            if owner != folder:
                continue
            name = safe_path(path.relative_to(folder).as_posix())
            if name != path.relative_to(folder).as_posix():
                raise ValueError('Ambiguous on-disk spelling: '+name)
            if path.suffix.casefold() in ('.pfx','.p12','.pvk','.key'):
                raise ValueError('A private key container is not a driver dependency: '+name)
            files[name] = path.read_bytes()
            if re.search(br'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----',files[name]):
                raise ValueError('Private key in driver input: '+name)
        if len({name.casefold() for name in files}) != len(files):
            raise ValueError('Windows filenames collide in '+str(folder))
        original = {n:sha256(v).hexdigest() for n,v in files.items()}
        case = {n.casefold():n for n in files}
        catalogs,updated = {},[]
        for name in list(files):
            if not name.lower().endswith('.inf'):
                continue
            cat,patched,required = parse_inf(name,files[name],files)
            cat = case.setdefault(cat.casefold(),cat)
            catalogs.setdefault(cat,{})[name] = required
            if files[name] != patched:
                updated.append(name)
                files[name] = patched
        folder_name = folder.relative_to(root).as_posix()
        packages.append(Package(folder_name,files,original,catalogs,updated))
    return packages
