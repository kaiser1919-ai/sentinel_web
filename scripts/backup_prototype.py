"""Bounded backup helper for isolated managed update tests.

Not a backup/restore solution: no integration, owner approval, restore, crash
recovery or protection from same-UID writers. Never point at real user data.
"""
import ctypes
import errno
import hashlib
import json
import os
import re
import stat
import zipfile

MAX_TOTAL=128*1024*1024
MAX_FILE=32*1024*1024
MAX_ENTRIES=2000
MAX_DEPTH=32
NAME=re.compile(r'^backup-[a-f0-9]{32}\.zip$')
class BackupError(Exception):pass
def fail(code):raise BackupError(code)
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf8')
def sha(data):return hashlib.sha256(data).hexdigest()
def destination_outside_source(source,destination):
    """Walk pinned parents; not proof against a simultaneous rename/mount."""
    target=os.fstat(source);current=os.dup(destination)
    try:
        for _ in range(1024):
            info=os.fstat(current)
            if (info.st_dev,info.st_ino)==(target.st_dev,target.st_ino):return False
            parent=os.open('..',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=current)
            parent_info=os.fstat(parent)
            if (parent_info.st_dev,parent_info.st_ino)==(info.st_dev,info.st_ino):
                os.close(parent);return True
            os.close(current);current=parent
        return False
    except OSError:return False
    finally:os.close(current)
def mount_id(fd):
    try:
        with open('/proc/self/fdinfo/'+str(fd),encoding='ascii') as f:info=f.read(4097)
        ids=[x.split(':',1)[1].strip() for x in info.splitlines() if x.startswith('mnt_id:')]
        if len(info)>4096 or len(ids)!=1 or not ids[0].isdigit() or int(ids[0])<=0:fail('BACKUP_MOUNT_UNAVAILABLE')
        return int(ids[0])
    except (OSError,UnicodeError,ValueError):fail('BACKUP_MOUNT_UNAVAILABLE')

def capture(root):
    root_stat=os.fstat(root)
    if not stat.S_ISDIR(root_stat.st_mode) or root_stat.st_uid!=os.getuid():fail('BACKUP_ROOT_UNSAFE')
    root_mount=mount_id(root);files={};dirs={};total=0
    def walk(fd,parts):
        nonlocal total
        if len(parts)>MAX_DEPTH:fail('BACKUP_DEPTH_LIMIT')
        before=os.fstat(fd)
        if not stat.S_ISDIR(before.st_mode) or before.st_uid!=os.getuid() or mount_id(fd)!=root_mount:fail('BACKUP_BOUNDARY_UNSAFE')
        path='/'.join(parts);dirs[path]=stat.S_IMODE(before.st_mode)
        names=sorted(os.listdir(fd))
        if len(names)+len(files)+len(dirs)>MAX_ENTRIES:fail('BACKUP_ENTRY_LIMIT')
        for name in names:
            if not name or name in ('.','..') or '/' in name or '\\' in name or any(ord(c)<32 or ord(c)==127 for c in name):fail('BACKUP_NAME_UNSAFE')
            try:name.encode('utf8')
            except UnicodeError:fail('BACKUP_NAME_UNSAFE')
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if st.st_uid!=os.getuid() or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):fail('BACKUP_ENTRY_UNSAFE')
            flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
            if stat.S_ISDIR(st.st_mode):flags|=os.O_DIRECTORY
            item=os.open(name,flags,dir_fd=fd)
            try:
                opened=os.fstat(item)
                if (st.st_dev,st.st_ino,st.st_mode)!=(opened.st_dev,opened.st_ino,opened.st_mode) or mount_id(item)!=root_mount:fail('BACKUP_CHANGED')
                if stat.S_ISDIR(opened.st_mode):walk(item,parts+[name]);continue
                if opened.st_nlink!=1 or opened.st_size>MAX_FILE:fail('BACKUP_ENTRY_UNSAFE')
                data=[];size=0
                while True:
                    block=os.read(item,min(65536,MAX_FILE+1-size))
                    if not block:break
                    size+=len(block)
                    if size>MAX_FILE:fail('BACKUP_FILE_LIMIT')
                    data.append(block)
                after=os.fstat(item);now=os.stat(name,dir_fd=fd,follow_symlinks=False)
                fields=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                if fields(opened)!=fields(after) or fields(after)!=fields(now) or size!=opened.st_size:fail('BACKUP_CHANGED')
                total+=size
                if total>MAX_TOTAL:fail('BACKUP_TOTAL_LIMIT')
                files['/'.join(parts+[name])]={'bytes':b''.join(data),'mode':stat.S_IMODE(opened.st_mode)}
            finally:os.close(item)
        after=os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_mtime_ns,after.st_ctime_ns) or sorted(os.listdir(fd))!=names:fail('BACKUP_CHANGED')
    try:walk(root,[])
    except BackupError:raise
    except (OSError,ValueError):fail('BACKUP_CHANGED')
    return {'dirs':dirs,'files':files}

def make_backup(root,destination,name,*,before_publish=None):
    if not isinstance(name,str) or not NAME.fullmatch(name):fail('BACKUP_NAME_INVALID')
    target=os.fstat(destination);source=os.fstat(root)
    if not stat.S_ISDIR(target.st_mode) or target.st_uid!=os.getuid() or target.st_mode&0o077 or not destination_outside_source(root,destination):fail('BACKUP_DESTINATION_UNSAFE')
    snapshot=capture(root);manifest={'schema':1,'directories':snapshot['dirs'],'files':{p:{'size':len(v['bytes']),'sha256':sha(v['bytes']),'mode':v['mode']} for p,v in snapshot['files'].items()}}
    item=None;published=False
    try:
        if not hasattr(os,'O_TMPFILE'):fail('BACKUP_ATOMIC_CREATE_UNAVAILABLE')
        try:item=os.open('.',os.O_RDWR|os.O_TMPFILE|os.O_CLOEXEC,0o600,dir_fd=destination)
        except OSError as e:
            if e.errno in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EISDIR,errno.EPERM):fail('BACKUP_ATOMIC_CREATE_UNAVAILABLE')
            fail('BACKUP_OUTCOME_UNKNOWN')
        with os.fdopen(os.dup(item),'w+b') as stream:
            with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_STORED,allowZip64=True) as archive:
                archive.writestr('manifest.json',canonical(manifest))
                for path,data in sorted(snapshot['files'].items()):archive.writestr('files/'+path,data['bytes'])
            stream.flush();os.fsync(stream.fileno())
        if capture(root)!=snapshot:fail('BACKUP_SOURCE_CHANGED')
        if before_publish:before_publish()
        if capture(root)!=snapshot:fail('BACKUP_SOURCE_CHANGED')
        fn=getattr(ctypes.CDLL(None,use_errno=True),'linkat',None)
        if fn is None:fail('BACKUP_ATOMIC_CREATE_UNAVAILABLE')
        fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int];fn.restype=ctypes.c_int
        target_name=os.fsencode(name)
        result=fn(item,b'',destination,target_name,0x1000)  # AT_EMPTY_PATH
        if result!=0 and ctypes.get_errno()==errno.ENOENT:
            # Follow only our still-open anonymous file. linkat never replaces a name.
            result=fn(-100,os.fsencode(f'/proc/self/fd/{item}'),destination,target_name,0x400)
        if result!=0:
            code=ctypes.get_errno()
            if code==errno.EEXIST:fail('BACKUP_CONFLICT')
            if code in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EPERM):fail('BACKUP_ATOMIC_CREATE_UNAVAILABLE')
            fail('BACKUP_OUTCOME_UNKNOWN')
        published=True;os.fsync(destination)
        if capture(root)!=snapshot:fail('BACKUP_OUTCOME_UNKNOWN')
        expected=sha(canonical(manifest))
        def identity(info):return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
        pinned=os.fstat(item)
        if pinned.st_nlink!=1 or identity(pinned)!=identity(os.stat(name,dir_fd=destination,follow_symlinks=False)):fail('BACKUP_OUTCOME_UNKNOWN')
        checked=verify_backup(destination,name,expected)
        if checked['files']!=len(snapshot['files']) or identity(pinned)!=identity(os.fstat(item)) or identity(pinned)!=identity(os.stat(name,dir_fd=destination,follow_symlinks=False)):fail('BACKUP_OUTCOME_UNKNOWN')
        return {'name':name,'manifestSha256':expected,'files':len(snapshot['files']),
                'archiveIdentity':list(identity(pinned))}
    except BackupError as e:
        if published:raise BackupError('BACKUP_OUTCOME_UNKNOWN') from e
        raise
    except Exception as e:raise BackupError('BACKUP_OUTCOME_UNKNOWN') from e
    finally:
        if item is not None:os.close(item)


def verify_backup(directory,name,expected_manifest_sha256,*,_include_manifest=False,_include_contents=False):
    """Bounded, read-only fixture validation; expected digest must be trusted separately."""
    if not isinstance(name,str) or not NAME.fullmatch(name) or not isinstance(expected_manifest_sha256,str) or not re.fullmatch('[a-f0-9]{64}',expected_manifest_sha256):fail('BACKUP_VERIFY_INPUT_INVALID')
    fd=None
    def clean(path,root=False):
        if root and path=='':return True
        return isinstance(path,str) and bool(path) and len(path)<=4096 and all(p not in ('','.','..') and '\\' not in p and all(ord(c)>=32 and ord(c)!=127 for c in p) for p in path.split('/')) and len(path.split('/'))<=MAX_DEPTH
    def mode(v):return type(v) is int and 0<=v<=0o7777
    try:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or before.st_nlink!=1 or before.st_mode&0o077 or before.st_size>MAX_TOTAL+8*1024*1024:fail('BACKUP_ARCHIVE_UNSAFE')
        with os.fdopen(os.dup(fd),'rb') as stream,zipfile.ZipFile(stream,'r') as archive:
            infos=archive.infolist();names=[i.filename for i in infos]
            if len(infos)>MAX_ENTRIES+1 or len(names)!=len(set(names)) or names.count('manifest.json')!=1:fail('BACKUP_ARCHIVE_INVALID')
            if any(i.compress_type!=zipfile.ZIP_STORED or i.flag_bits&1 or i.is_dir() for i in infos):fail('BACKUP_ARCHIVE_INVALID')
            info=archive.getinfo('manifest.json')
            if info.file_size>1024*1024:fail('BACKUP_ARCHIVE_INVALID')
            raw=archive.read(info)
            if sha(raw)!=expected_manifest_sha256:fail('BACKUP_MANIFEST_MISMATCH')
            try:manifest=json.loads(raw.decode('utf8'))
            except (UnicodeError,ValueError):fail('BACKUP_ARCHIVE_INVALID')
            if not isinstance(manifest,dict) or set(manifest)!={'schema','directories','files'} or type(manifest['schema']) is not int or manifest['schema']!=1 or canonical(manifest)!=raw:fail('BACKUP_ARCHIVE_INVALID')
            dirs,files=manifest['directories'],manifest['files']
            if not isinstance(dirs,dict) or not isinstance(files,dict) or '' not in dirs or len(dirs)+len(files)>MAX_ENTRIES:fail('BACKUP_ARCHIVE_INVALID')
            if any(not clean(p,True) or not mode(m) for p,m in dirs.items()):fail('BACKUP_ARCHIVE_INVALID')
            if any(p and '/'.join(p.split('/')[:-1]) not in dirs for p in dirs):fail('BACKUP_ARCHIVE_INVALID')
            if any(not clean(p) or '/'.join(p.split('/')[:-1]) not in dirs or p in dirs for p in files):fail('BACKUP_ARCHIVE_INVALID')
            if set(names)!={'manifest.json',*('files/'+p for p in files)}:fail('BACKUP_ARCHIVE_INVALID')
            total=0;contents={}
            for path,meta in files.items():
                if not isinstance(meta,dict) or set(meta)!={'size','sha256','mode'} or type(meta['size']) is not int or not 0<=meta['size']<=MAX_FILE or not isinstance(meta['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',meta['sha256']) or not mode(meta['mode']):fail('BACKUP_ARCHIVE_INVALID')
                total+=meta['size']
                if total>MAX_TOTAL:fail('BACKUP_ARCHIVE_INVALID')
                entry=archive.getinfo('files/'+path)
                if entry.file_size!=meta['size'] or entry.compress_size!=entry.file_size:fail('BACKUP_ARCHIVE_INVALID')
                raw_file=archive.read(entry)
                if sha(raw_file)!=meta['sha256']:fail('BACKUP_CONTENT_MISMATCH')
                if _include_contents:contents[path]=raw_file
        after=os.fstat(fd);visible=os.stat(name,dir_fd=directory,follow_symlinks=False)
        fields=lambda st:(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if fields(before)!=fields(after) or fields(after)!=fields(visible):fail('BACKUP_CHANGED')
        result={'manifestSha256':expected_manifest_sha256,'files':len(files),'bytes':total,
                'archiveIdentity':list(fields(after))}
        if _include_manifest:result['manifest']=manifest
        if _include_contents:result['contents']=contents
        return result
    except BackupError:raise
    except (OSError,ValueError,RuntimeError,KeyError,zipfile.BadZipFile,OverflowError):fail('BACKUP_ARCHIVE_INVALID')
    finally:
        if fd is not None:os.close(fd)


def restore_plan(backup_dir,name,expected_manifest_sha256,destination):
    """Non-executable fixture-only plan; never grants consent or writes files."""
    verified=verify_backup(backup_dir,name,expected_manifest_sha256,_include_manifest=True)
    manifest=verified['manifest'];root=os.fstat(destination)
    if not stat.S_ISDIR(root.st_mode) or root.st_uid!=os.getuid() or root.st_mode&0o077:fail('RESTORE_DESTINATION_UNSAFE')
    root_mount=mount_id(destination)
    def inspect(path,directory):
        parts=path.split('/') if path else []
        fd=os.dup(destination)
        try:
            for index,part in enumerate(parts):
                want_dir=index<len(parts)-1 or directory
                flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|(os.O_DIRECTORY if want_dir else 0)
                try:nxt=os.open(part,flags,dir_fd=fd)
                except FileNotFoundError:return {'state':'absent'}
                except OSError:fail('RESTORE_TARGET_UNSAFE')
                os.close(fd);fd=nxt;st=os.fstat(fd)
                if st.st_uid!=os.getuid() or mount_id(fd)!=root_mount or (want_dir and not stat.S_ISDIR(st.st_mode)) or (not want_dir and (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>MAX_FILE)):fail('RESTORE_TARGET_UNSAFE')
            st=os.fstat(fd)
            fingerprint={'dev':st.st_dev,'ino':st.st_ino,'mode':stat.S_IMODE(st.st_mode),'size':st.st_size,'mtimeNs':st.st_mtime_ns,'ctimeNs':st.st_ctime_ns}
            if directory:return {'state':'present','fingerprint':fingerprint}
            hasher=hashlib.sha256();size=0
            while True:
                chunk=os.read(fd,min(65536,MAX_FILE+1-size))
                if not chunk:break
                size+=len(chunk)
                if size>MAX_FILE:fail('RESTORE_TARGET_UNSAFE')
                hasher.update(chunk)
            after=os.fstat(fd)
            if (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_mode,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or size!=st.st_size:fail('RESTORE_TARGET_CHANGED')
            return {'state':'present','fingerprint':fingerprint,'sha256':hasher.hexdigest()}
        finally:os.close(fd)
    directories={p:inspect(p,True) for p in sorted(manifest['directories'])}
    files={p:inspect(p,False) for p in sorted(manifest['files'])}
    conflicts=[]
    for path,existing in files.items():
        if existing['state']=='present' and (existing['sha256']!=manifest['files'][path]['sha256'] or existing['fingerprint']['mode']!=manifest['files'][path]['mode']):conflicts.append(path)
    for path,existing in directories.items():
        if existing['state']=='present' and existing['fingerprint']['mode']!=manifest['directories'][path]:conflicts.append(path)
    body={'schema':1,'kind':'fixture-restore-plan','manifestSha256':expected_manifest_sha256,
          'archiveIdentity':verified['archiveIdentity'],
          'destinationIdentity':[root.st_dev,root.st_ino],'directories':directories,'files':files,
          'conflicts':sorted(conflicts),'executable':False,'blockers':['RESTORE_COMMIT_NOT_READY']}
    return {**body,'planSha256':sha(canonical(body))}


def revalidate_restore_plan(backup_dir,name,expected_manifest_sha256,destination,plan):
    """Preliminary read-only comparison; a match never authorizes restore."""
    if not isinstance(plan,dict) or plan.get('executable') is not False:fail('RESTORE_PLAN_INVALID')
    if restore_plan(backup_dir,name,expected_manifest_sha256,destination)!=plan:fail('RESTORE_PLAN_STALE')
    return {'valid':True,'executable':False}


def restore_to_empty_fixture(backup_dir,name,expected_manifest_sha256,destination,plan,*,before_publish=None):
    """Fail closed: even empty-target extraction is unsafe under same-UID races."""
    fail('FIXTURE_RESTORE_NOT_READY')


def _unsafe_restore_to_empty_fixture_experiment(backup_dir,name,expected_manifest_sha256,destination,plan,*,before_publish=None):
    """Extract a verified archive into an empty fixture directory, never in-place.

    This is NOT a product restore or permission to use real data. Noncooperating
    same-UID directory replacement remains unresolved; partial output is retained.
    """
    revalidate_restore_plan(backup_dir,name,expected_manifest_sha256,destination,plan)
    if plan['conflicts'] or os.listdir(destination):fail('FIXTURE_RESTORE_NOT_EMPTY')
    if not destination_outside_source(destination,backup_dir) or not destination_outside_source(backup_dir,destination):fail('FIXTURE_RESTORE_OVERLAP')
    data=verify_backup(backup_dir,name,expected_manifest_sha256,_include_manifest=True,_include_contents=True)
    if data['archiveIdentity']!=plan['archiveIdentity']:fail('RESTORE_PLAN_STALE')
    manifest=data['manifest'];contents=data['contents']
    if any(mode&0o7000 for mode in manifest['directories'].values()) or any(meta['mode']&0o7000 for meta in manifest['files'].values()):fail('FIXTURE_RESTORE_MODE_UNSUPPORTED')
    descriptors={'':os.dup(destination)};changed=False;root_mount=mount_id(destination)
    try:
        for path in sorted((p for p in manifest['directories'] if p),key=lambda x:(x.count('/'),x)):
            parent,_,leaf=path.rpartition('/');parent_fd=descriptors[parent]
            try:os.mkdir(leaf,0o700,dir_fd=parent_fd)
            except FileExistsError:fail('FIXTURE_RESTORE_CONFLICT')
            changed=True;os.fsync(parent_fd)
            # No known portable atomic mkdir+open: even this inode comparison
            # cannot detect substitution before the first stat; fixture only.
            entry=os.stat(leaf,dir_fd=parent_fd,follow_symlinks=False)
            child=os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent_fd)
            opened=os.fstat(child)
            if not stat.S_ISDIR(entry.st_mode) or (entry.st_dev,entry.st_ino)!=(opened.st_dev,opened.st_ino) or opened.st_uid!=os.getuid() or mount_id(child)!=root_mount:
                os.close(child);fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
            descriptors[path]=child
        for path in sorted(contents):
            parent,_,leaf=path.rpartition('/');parent_fd=descriptors[parent];item=None;published=False
            try:
                if not hasattr(os,'O_TMPFILE'):fail('FIXTURE_RESTORE_UNAVAILABLE')
                try:item=os.open('.',os.O_RDWR|os.O_TMPFILE|os.O_CLOEXEC,0o600,dir_fd=parent_fd)
                except OSError as exc:
                    if exc.errno in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EISDIR,errno.EPERM):fail('FIXTURE_RESTORE_UNAVAILABLE')
                    fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
                pending=memoryview(contents[path])
                while pending:
                    n=os.write(item,pending)
                    if n<=0:fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
                    pending=pending[n:]
                os.fchmod(item,manifest['files'][path]['mode']);os.fsync(item)
                if before_publish:before_publish(path,parent_fd)
                fn=getattr(ctypes.CDLL(None,use_errno=True),'linkat',None)
                if fn is None:fail('FIXTURE_RESTORE_UNAVAILABLE')
                fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int];fn.restype=ctypes.c_int
                if fn(item,b'',parent_fd,os.fsencode(leaf),0x1000)!=0:
                    code=ctypes.get_errno()
                    if code==errno.EEXIST:fail('FIXTURE_RESTORE_CONFLICT')
                    if code in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EPERM):fail('FIXTURE_RESTORE_UNAVAILABLE')
                    fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
                published=True;changed=True;os.fsync(parent_fd)
                linked=os.stat(leaf,dir_fd=parent_fd,follow_symlinks=False);actual=os.fstat(item)
                if not stat.S_ISREG(linked.st_mode) or (linked.st_dev,linked.st_ino)!=(actual.st_dev,actual.st_ino) or actual.st_nlink!=1 or actual.st_size!=len(contents[path]):fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
            except BackupError:
                if published:fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
                raise
            finally:
                if item is not None:os.close(item)
        for path in sorted((p for p in descriptors if p),key=lambda x:(-x.count('/'),x)):
            os.fchmod(descriptors[path],manifest['directories'][path]);os.fsync(descriptors[path])
        result=capture(destination)
        summary={'schema':1,'directories':result['dirs'],'files':{p:{'size':len(v['bytes']),'sha256':sha(v['bytes']),'mode':v['mode']} for p,v in sorted(result['files'].items())}}
        if summary!=manifest or verify_backup(backup_dir,name,expected_manifest_sha256)['archiveIdentity']!=plan['archiveIdentity']:
            fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
        return {'restored':True,'fixtureOnly':True,'files':len(contents)}
    except BackupError:
        if changed:fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
        raise
    except Exception:fail('FIXTURE_RESTORE_OUTCOME_UNKNOWN')
    finally:
        for fd in descriptors.values():os.close(fd)
