"""All untrusted paths are relative; traverse with directory fds and O_NOFOLLOW.
No shell, symlink following, hardlink reads, or direct writes to existing inodes.
"""
import os, sys, json, stat, hashlib, base64, fcntl, unicodedata, ctypes, errno, re

LIMIT=int(os.environ.get('AGENT_WEB_FILE_LIMIT',25*1024*1024))
EDIT=2*1024*1024
def open_root(path):
    if not isinstance(path,str) or not path.startswith('/') or '..' in path.split('/'):
        raise ValueError('INVALID_ROOT')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in path.split('/'):
            if not part:continue
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=nxt
        return fd
    except BaseException:os.close(fd);raise
ROOT=open_root(sys.argv[1])
# Pin the originally approved root in the parent; refuse substitution on every
# worker invocation. Holding fd 3 also prevents inode reuse after unlink.
pinned=os.fstat(3); actual=os.fstat(ROOT)
if (pinned.st_dev,pinned.st_ino)!=(actual.st_dev,actual.st_ino):
    os.close(ROOT)
    print(json.dumps({'ok':False,'error':'FILE_GRANT_ROOT_CHANGED'}))
    sys.exit(0)
NOFOLLOW=os.O_NOFOLLOW|os.O_CLOEXEC
DIR=os.O_RDONLY|os.O_DIRECTORY|NOFOLLOW
locks=os.open(sys.argv[2],os.O_CREAT|os.O_RDWR|NOFOLLOW,0o600)
lockstat=os.fstat(locks)
if not stat.S_ISREG(lockstat.st_mode) or lockstat.st_nlink!=1:raise ValueError('UNSAFE_LOCK')
fcntl.flock(locks,fcntl.LOCK_EX)
A=json.load(sys.stdin)
PROTECTED=set(A.get('_protected',[]))
OWNER_FULL=False

class Denied(Exception): pass

def error(code): raise Denied(code)

ROOT_MOUNT=None
def mount_id(fd):
    """Read the kernel mount identity for the opened object; fail closed."""
    try:
        with open('/proc/self/fdinfo/'+str(fd),encoding='ascii') as f:
            text=f.read(4097)
        if len(text)>4096:error('FILE_MOUNT_ID_UNAVAILABLE')
        rows=[line.split(':',1)[1].strip() for line in text.splitlines() if line.startswith('mnt_id:')]
        if len(rows)!=1 or not rows[0].isdigit() or len(rows[0])>20:error('FILE_MOUNT_ID_UNAVAILABLE')
        value=int(rows[0])
        if value<=0:error('FILE_MOUNT_ID_UNAVAILABLE')
        return value
    except (OSError,UnicodeError,ValueError):error('FILE_MOUNT_ID_UNAVAILABLE')

def scoped_dir(parent,name):
    fd=os.open(name,DIR,dir_fd=parent)
    try:
        if mount_id(fd)!=ROOT_MOUNT:error('FILE_MOUNT_BOUNDARY')
        return fd
    except:
        os.close(fd);raise

def link_anonymous(source_fd, target_fd, name):
    """Publish an O_TMPFILE inode exactly once without a replaceable staging path."""
    libc=ctypes.CDLL(None,use_errno=True)
    fn=getattr(libc,'linkat',None)
    if fn is None:error('FILE_ATOMIC_CREATE_UNAVAILABLE')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int]
    fn.restype=ctypes.c_int
    target=os.fsencode(name)
    result=fn(source_fd,b'',target_fd,target,0x1000)  # AT_EMPTY_PATH
    if result!=0 and ctypes.get_errno()==errno.ENOENT:
        # Publish only the already-verified, still-open O_TMPFILE.
        result=fn(-100,os.fsencode(f'/proc/self/fd/{source_fd}'),target_fd,target,0x400)
    if result!=0:
        e=ctypes.get_errno()
        if e==errno.EEXIST:error('FILE_EXISTS')
        if e in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EPERM):error('FILE_ATOMIC_CREATE_UNAVAILABLE')
        # Unexpected failure is not proof that no directory entry was created.
        error('FILE_RECOVERY_REQUIRED')

def open_anonymous(target_fd):
    if not hasattr(os,'O_TMPFILE'):error('FILE_ATOMIC_CREATE_UNAVAILABLE')
    try:
        return os.open('.',os.O_WRONLY|os.O_TMPFILE|os.O_CLOEXEC,0o600,dir_fd=target_fd)
    except OSError as e:
        if e.errno in (errno.EOPNOTSUPP,errno.ENOSYS,errno.EINVAL,errno.EISDIR,errno.EPERM):error('FILE_ATOMIC_CREATE_UNAVAILABLE')
        raise

def rename_entry(src_fd, src_name, dst_fd, dst_name, replace=False):
    """Atomic rename within one filesystem; without replace an existing target is never overwritten."""
    libc=ctypes.CDLL(None,use_errno=True)
    fn=getattr(libc,'renameat2',None)
    if fn is None:error('FILE_ATOMIC_CREATE_UNAVAILABLE')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    if fn(src_fd,os.fsencode(src_name),dst_fd,os.fsencode(dst_name),0 if replace else 1)!=0:
        e=ctypes.get_errno()
        if e in (errno.EEXIST,errno.ENOTEMPTY,errno.EISDIR,errno.ENOTDIR):error('FILE_EXISTS')
        if e in (errno.ENOSYS,errno.EINVAL,errno.EOPNOTSUPP):error('FILE_ATOMIC_CREATE_UNAVAILABLE')
        raise OSError(e,os.strerror(e))

def publish_replace(w, dst_fd, dst_name):
    """Publish a verified O_TMPFILE over an existing regular file via a hidden same-dir link."""
    tmp='.agent-web-write-'+os.urandom(12).hex()
    link_anonymous(w,dst_fd,tmp)
    try:
        rename_entry(dst_fd,tmp,dst_fd,dst_name,replace=True)
        os.fsync(dst_fd)
    except:
        try:os.unlink(tmp,dir_fd=dst_fd)
        except OSError:error('FILE_RECOVERY_REQUIRED')
        raise

def publish_new(w, dst_fd, dst_name):
    linked=False
    try:
        link_anonymous(w,dst_fd,dst_name);linked=True
        os.fsync(dst_fd)
    except:
        if linked:error('FILE_RECOVERY_REQUIRED')
        raise
def parts(path, allow_root=False):
    if not isinstance(path,str) or len(path)>4096: error('INVALID_PATH')
    if path=='':
        if allow_root:return []
        error('ROOT_OPERATION_FORBIDDEN')
    p=path.split('/')
    if any(x in ('','.','..') or '\\' in x or any(unicodedata.category(c).startswith('C') for c in x) for x in p):error('INVALID_PATH')
    return p

def secret(path):
    if OWNER_FULL:return False
    # Empty protected relative path denotes the complete granted root.
    if '' in PROTECTED:return True
    low=[s.lower() for s in path.split('/')]
    return (any(s in {'.ssh','.aws','.gnupg','.azure','.kube','.agent-web','.runtime','.agent','.codex','.claude','.maintenance','logs','keyrings',
                       '.env','.netrc','.npmrc','.pypirc','.claude.json','auth.json','credentials.json','bots.json','gateway-token','web-auth.json'}
                or s.startswith(('.env.','.agent-web-')) or s.endswith(('.pem','.key','.p12','.pfx','.kdbx'))
                or any(w in s for w in ('credential','password','secret','access_token','refresh_token')) for s in low)
      or any(path==x or path.startswith(x+'/') for x in PROTECTED))

def checked(path, root=False):
    p=parts(path,root)
    if secret(path):error('PROTECTED_PATH')
    return p

def directory(p):
    fd=os.dup(ROOT)
    try:
        for part in p:
            nxt=scoped_dir(fd,part);os.close(fd);fd=nxt
        return fd
    except:os.close(fd);raise

def parent(path):
    p=checked(path); return directory(p[:-1]),p[-1]

def regular(fd,name):
    f=os.open(name,os.O_RDONLY|NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    try:
        if mount_id(f)!=ROOT_MOUNT:error('FILE_MOUNT_BOUNDARY')
        s=os.fstat(f)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:error('UNSAFE_FILE')
        return f,s
    except:
        os.close(f);raise

def stat_digest(s):
    return hashlib.sha256(str((s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)).encode())

def fingerprint(fd,name,path):
    checked(path)
    s=os.stat(name,dir_fd=fd,follow_symlinks=False)
    if stat.S_ISLNK(s.st_mode):error('SYMLINK_FORBIDDEN')
    h=stat_digest(s)
    if stat.S_ISDIR(s.st_mode):
        d=scoped_dir(fd,name)
        try:
            current=os.fstat(d)
            if (current.st_dev,current.st_ino)!=(s.st_dev,s.st_ino):error('FILE_CONFLICT')
            for child in sorted(os.listdir(d)):h.update(child.encode());h.update(fingerprint(d,child,path+'/'+child).encode())
        finally:os.close(d)
    elif stat.S_ISREG(s.st_mode):
        f,current=regular(fd,name)
        try:
            if stat_digest(current).hexdigest()!=h.hexdigest():error('FILE_CONFLICT')
        finally:os.close(f)
    else:error('UNSAFE_FILE')
    return h.hexdigest()

def verify(fd,name,path,expected):
    current=fingerprint(fd,name,path)
    if expected!=current:error('FILE_CONFLICT')
    return current

def require_source_version(expected):
    if not isinstance(expected,str) or not re.fullmatch(r'[0-9a-f]{64}',expected):
        error('FILE_SOURCE_VERSION_REQUIRED')

def verify_source(fd,name,path,expected):
    try:return verify(fd,name,path,expected)
    except FileNotFoundError:error('FILE_CONFLICT')

def data(fd,name,maxsize):
    f,s=regular(fd,name)
    try:
        if s.st_size>maxsize:error('FILE_TOO_LARGE')
        chunks=[];total=0
        while True:
            b=os.read(f,min(65536,maxsize+1-total))
            if not b:break
            total+=len(b)
            if total>maxsize:error('FILE_TOO_LARGE')
            chunks.append(b)
        return b''.join(chunks)
    finally:os.close(f)

def attachment_header(raw,total,expected_id):
    """Validate bounded append-only metadata; never expose invalid contents."""
    if len(raw)<12 or raw[:8]!=b'AWBLOB1\n':error('ATTACHMENT_STORE_INVALID')
    length=int.from_bytes(raw[8:12],'big')
    if length<1 or length>8192 or len(raw)<12+length:error('ATTACHMENT_STORE_INVALID')
    try:item=json.loads(raw[12:12+length].decode('utf-8'))
    except (UnicodeError,ValueError):error('ATTACHMENT_STORE_INVALID')
    if (not isinstance(item,dict) or set(item)!={'schema','id','name','size','sha256'} or
        type(item['schema']) is not int or item['schema']!=1 or item['id']!=expected_id or
        not isinstance(item['name'],str) or not item['name'] or item['name'].startswith('.') or
        re.search(r'[\\/\x00-\x1f\x7f]',item['name']) or
        re.search(r'(credential|password|secret|access_token|refresh_token)|\.(pem|key|p12|pfx|kdbx)$',item['name'],re.I) or
        re.fullmatch(r'(auth|bots|gateway-token)\.(json|txt)',item['name'],re.I) or
        type(item['size']) is not int or item['size']<0 or item['size']>25*1024*1024 or
        not isinstance(item['sha256'],str) or not re.fullmatch(r'[a-f0-9]{64}',item['sha256']) or
        total!=12+length+item['size']):error('ATTACHMENT_STORE_INVALID')
    try:
        if len(item['name'].encode('utf-16-le'))//2>200:error('ATTACHMENT_STORE_INVALID')
        canonical=json.dumps({'schema':1,'id':item['id'],'name':item['name'],'size':item['size'],'sha256':item['sha256']},ensure_ascii=False,separators=(',',':')).encode('utf-8')
    except UnicodeError:error('ATTACHMENT_STORE_INVALID')
    if raw[12:12+length]!=canonical:error('ATTACHMENT_STORE_INVALID')
    return item,12+length

def attachment_quota(max_entries,max_bytes):
    if type(max_entries) is not int or not 1<=max_entries<=1000 or type(max_bytes) is not int or not 1<=max_bytes<=512*1024*1024:
        error('ATTACHMENT_STORE_INVALID')
    names=os.listdir(ROOT)
    if len(names)>1000:error('ATTACHMENT_STORE_INVALID')
    total=0
    for name in names:
        m=re.fullmatch(r'([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\.awblob',name)
        if not m:error('ATTACHMENT_STORE_INVALID')
        f,s=regular(ROOT,name)
        try:
            if s.st_uid!=os.getuid() or s.st_mode&0o077 or s.st_size>25*1024*1024+8204:error('ATTACHMENT_STORE_INVALID')
            prefix=os.read(f,12)
            if len(prefix)!=12:error('ATTACHMENT_STORE_INVALID')
            length=int.from_bytes(prefix[8:12],'big')
            if length<1 or length>8192:error('ATTACHMENT_STORE_INVALID')
            header=b''
            while len(header)<length:
                chunk=os.read(f,length-len(header))
                if not chunk:error('ATTACHMENT_STORE_INVALID')
                header+=chunk
            item,_=attachment_header(prefix+header,s.st_size,m.group(1))
            if stat_digest(os.fstat(f)).hexdigest()!=stat_digest(s).hexdigest():error('ATTACHMENT_STORE_INVALID')
            total+=item['size']
        finally:os.close(f)
    return len(names),total

def copy_regular_new(src,name,dst,target,path,version):
    """Copy one regular file to a new name; never replace any directory entry."""
    r,opened=regular(src,name);w=None
    try:
        if stat_digest(opened).hexdigest()!=version:error('FILE_CONFLICT')
        w=open_anonymous(dst)
        digest=hashlib.sha256()
        while True:
            chunk=os.read(r,65536)
            if not chunk:break
            digest.update(chunk);view=memoryview(chunk)
            while view:
                written=os.write(w,view)
                if written<=0:raise OSError(errno.EIO,'WRITE_FAILED')
                view=view[written:]
        os.fchmod(w,opened.st_mode&0o777)
        os.fsync(w)
        if stat_digest(os.fstat(r)).hexdigest()!=version:error('FILE_CONFLICT')
        verify(src,name,path,version)
        publish_new(w,dst,target)
        return digest.hexdigest()
    finally:
        os.close(r)
        if w is not None:os.close(w)

def copy_tree(src_parent, src_name, src_path, dst_parent, dst_name):
    """Copy a validated directory tree into a private staging name, then publish without overwrite."""
    staging='.agent-web-copy-'+os.urandom(12).hex()
    os.mkdir(staging,0o700,dir_fd=dst_parent)
    count=0
    def fill(sfd,sp,dst_fd):
        nonlocal count
        for child in os.listdir(sfd):
            count+=1
            if count>2000:error('EXPORT_TOO_LARGE')
            full=sp+'/'+child
            checked(full)
            s=os.stat(child,dir_fd=sfd,follow_symlinks=False)
            if stat.S_ISDIR(s.st_mode):
                sd=scoped_dir(sfd,child)
                try:
                    os.mkdir(child,0o700,dir_fd=dst_fd)
                    dd=scoped_dir(dst_fd,child)
                    try:
                        fill(sd,full,dd)
                        os.fchmod(dd,s.st_mode&0o777)
                    finally:os.close(dd)
                    os.fsync(dst_fd)
                finally:os.close(sd)
            else:
                rf,st=regular(sfd,child)
                os.close(rf)
                copy_regular_new(sfd,child,dst_fd,child,full,stat_digest(st).hexdigest())
        os.fsync(dst_fd)
    try:
        sfd=scoped_dir(src_parent,src_name)
        try:
            dfd=scoped_dir(dst_parent,staging)
            try:
                fill(sfd,src_path,dfd)
                os.fchmod(dfd,os.stat(src_name,dir_fd=src_parent,follow_symlinks=False).st_mode&0o777)
            finally:os.close(dfd)
        finally:os.close(sfd)
        rename_entry(dst_parent,staging,dst_parent,dst_name,replace=False)
        try:os.fsync(dst_parent)
        except OSError:error('FILE_RECOVERY_REQUIRED')
    except:
        try:remove_tree(dst_parent,staging,staging,internal=True)
        except Exception:pass
        raise

def remove_tree(parent_fd, name, path, internal=False):
    """Delete a verified regular file or directory tree; never follow links or cross mounts."""
    if internal and not re.fullmatch(r'\.agent-web-copy-[0-9a-f]{24}',name):error('INVALID_PATH')
    s=os.stat(name,dir_fd=parent_fd,follow_symlinks=False)
    if stat.S_ISREG(s.st_mode):
        f,current=regular(parent_fd,name)
        try:
            if current.st_nlink!=1:error('UNSAFE_FILE')
            os.unlink(name,dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:os.close(f)
        return
    if not stat.S_ISDIR(s.st_mode):error('UNSAFE_FILE')
    count=0
    def clear(dfd,dp,depth):
        nonlocal count
        if depth>64:error('EXPORT_TOO_LARGE')
        for child in os.listdir(dfd):
            count+=1
            if count>2000:error('EXPORT_TOO_LARGE')
            full=dp+'/'+child
            checked(full.split('/',1)[1] if internal else full)
            cs=os.stat(child,dir_fd=dfd,follow_symlinks=False)
            if stat.S_ISDIR(cs.st_mode):
                cd=scoped_dir(dfd,child)
                try:clear(cd,full,depth+1)
                finally:os.close(cd)
                try:os.rmdir(child,dir_fd=dfd)
                except OSError as e:
                    if e.errno in (errno.ENOTEMPTY,errno.EEXIST):error('FILE_CONFLICT')
                    raise
            else:
                f,st=regular(dfd,child)
                try:
                    if st.st_nlink!=1:error('UNSAFE_FILE')
                    os.unlink(child,dir_fd=dfd)
                finally:os.close(f)
        os.fsync(dfd)
    dfd=scoped_dir(parent_fd,name)
    try:clear(dfd,path,0)
    finally:os.close(dfd)
    try:os.rmdir(name,dir_fd=parent_fd)
    except OSError as e:
        if e.errno in (errno.ENOTEMPTY,errno.EEXIST):error('FILE_CONFLICT')
        raise
    os.fsync(parent_fd)

def run():
    global ROOT_MOUNT
    ROOT_MOUNT=mount_id(ROOT)
    if mount_id(3)!=ROOT_MOUNT:error('FILE_GRANT_ROOT_CHANGED')
    op=A['op'];path=A.get('path','')
    writable=A.get('_writable')
    if writable is not None:
        if not isinstance(writable,list) or not all(isinstance(p,str) and p and '/' not in p and p not in ('.','..') for p in writable):error('WRITE_POLICY_INVALID')
        def allowed(target):
            checked(target)
            if not any(target.startswith(p+'/') for p in writable):error('WRITE_SCOPE_FORBIDDEN')
        if op in ('mkdir','write','upload','delete','move'):allowed(path)
        if op in ('copy','move'):allowed(A.get('target',''))

    # Internal append-only attachment store operation. Never exposed through
    # Files.execute; the worker lock covers quota scan and atomic creation.
    if op=='append_attachment':
        if writable is not None:error('WRITE_SCOPE_FORBIDDEN')
        path=A.get('path');checked(path)
        m=re.fullmatch(r'([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\.awblob',path)
        if not m:error('ATTACHMENT_STORE_INVALID')
        try:raw=base64.b64decode(A['base64'],validate=True)
        except (KeyError,ValueError,TypeError):error('ATTACHMENT_STORE_INVALID')
        if len(raw)>LIMIT:error('FILE_TOO_LARGE')
        item,offset=attachment_header(raw,len(raw),m.group(1))
        if hashlib.sha256(raw[offset:]).hexdigest()!=item['sha256']:error('ATTACHMENT_STORE_INVALID')
        count,total=attachment_quota(A.get('maxEntries'),A.get('maxBytes'))
        if count>=A['maxEntries'] or total+item['size']>A['maxBytes']:error('ATTACHMENT_STORE_QUOTA')
        w=open_anonymous(ROOT);linked=False
        try:
            view=memoryview(raw)
            while view:
                written=os.write(w,view)
                if written<=0:raise OSError(errno.EIO,'WRITE_FAILED')
                view=view[written:]
            os.fsync(w);link_anonymous(w,ROOT,path);linked=True;os.fsync(ROOT)
        except:
            if linked:error('FILE_RECOVERY_REQUIRED')
            raise
        finally:os.close(w)
        return {'ok':True}

    if op=='list':
        p=checked(path,True);fd=directory(p)
        try:
            result=[]
            for name in sorted(os.listdir(fd),key=str.casefold):
                full='/'.join(p+[name]);s=os.stat(name,dir_fd=fd,follow_symlinks=False)
                kind='directory' if stat.S_ISDIR(s.st_mode) else 'link' if stat.S_ISLNK(s.st_mode) else 'file'
                try:parts(full);inaccessible=False
                except Denied:inaccessible=True
                # Do not present an unaddressable name as actionable, or render
                # its control/surrogate characters invisibly in the file tree.
                display=name.encode('unicode_escape').decode('ascii') if inaccessible else name
                result.append({'name':display,'path':full,'kind':kind,'size':s.st_size,'protected':inaccessible or secret(full) or kind=='link' or (kind=='file' and (s.st_nlink!=1 or not stat.S_ISREG(s.st_mode)))})
            return {'entries':sorted(result,key=lambda e:(e['kind']!='directory',e['name'].casefold()))}
        finally:os.close(fd)
    versioned_source=op in ('copy','move')
    if versioned_source:require_source_version(A.get('expected'))
    try:fd,name=parent(path)
    except FileNotFoundError:
        if versioned_source:error('FILE_CONFLICT')
        raise
    try:
        if op=='export':
            entries=[];total=0
            def walk(base,item,full,rel,depth):
                nonlocal total
                checked(full)
                if depth>64 or len(entries)>=2000:error('EXPORT_TOO_LARGE')
                s=os.stat(item,dir_fd=base,follow_symlinks=False)
                if stat.S_ISDIR(s.st_mode):
                    entries.append({'path':rel,'kind':'directory'})
                    d=scoped_dir(base,item)
                    try:
                        for child in sorted(os.listdir(d)):walk(d,child,full+'/'+child,rel+'/'+child,depth+1)
                    finally:os.close(d)
                else:
                    version=fingerprint(base,item,full)
                    # Size/limit and version must describe the same stat snapshot.
                    # A different entry between the first stat and fingerprint
                    # cannot be represented as a valid export manifest.
                    if stat_digest(s).hexdigest()!=version:error('FILE_CONFLICT')
                    if s.st_size>LIMIT:error('FILE_TOO_LARGE')
                    total+=s.st_size
                    if total>2*1024*1024*1024:error('EXPORT_TOO_LARGE')
                    f,current=regular(base,item)
                    try:
                        if stat_digest(current).hexdigest()!=version:error('FILE_CONFLICT')
                        digest=hashlib.sha256()
                        while True:
                            chunk=os.read(f,65536)
                            if not chunk:break
                            digest.update(chunk)
                        # The fd follows the original inode, so a name swap during
                        # hashing is only visible through a fresh by-name stat.
                        if stat_digest(os.stat(item,dir_fd=base,follow_symlinks=False)).hexdigest()!=version:error('FILE_CONFLICT')
                    finally:os.close(f)
                    entries.append({'path':rel,'kind':'file','size':s.st_size,'version':version,'sha256':digest.hexdigest()})
            if not stat.S_ISDIR(os.stat(name,dir_fd=fd,follow_symlinks=False).st_mode):error('UNSAFE_DIRECTORY')
            walk(fd,name,path,name,0)
            return {'name':name,'entries':entries,'bytes':total}
        if op=='fingerprint':return {'version':fingerprint(fd,name,path),'directory':stat.S_ISDIR(os.stat(name,dir_fd=fd,follow_symlinks=False).st_mode)}
        if op in ('read','download'):
            before=fingerprint(fd,name,path)
            if A.get('expected') is not None and A['expected']!=before:error('FILE_CONFLICT')
            raw=data(fd,name,EDIT if op=='read' else LIMIT)
            verify(fd,name,path,before)
            if op=='read':
                if b'\x00' in raw:error('BINARY_FILE')
                try:value=raw.decode('utf-8')
                except UnicodeDecodeError:error('BINARY_FILE')
                return {'text':value,'version':before}
            return {'base64':base64.b64encode(raw).decode(),'name':name,'version':before}
        if op=='mkdir':
            os.mkdir(name,0o700,dir_fd=fd)
            try:os.fsync(fd)
            except OSError:error('FILE_RECOVERY_REQUIRED')
            return {'ok':True}
        if op in ('write','upload'):
            raw=A.get('text','').encode('utf-8') if op=='write' else base64.b64decode(A['base64'],validate=True)
            if len(raw)>(EDIT if op=='write' else LIMIT):error('FILE_TOO_LARGE')
            try:existing=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:existing=None
            if existing is not None:
                if A.get('expected') is None:error('FILE_EXISTS')
                if not stat.S_ISREG(existing.st_mode) or existing.st_nlink!=1:error('UNSAFE_FILE')
                verify(fd,name,path,A['expected'])
            elif A.get('expected') is not None:error('FILE_CONFLICT')
            w=open_anonymous(fd)
            try:
                v=memoryview(raw)
                while v:
                    written=os.write(w,v)
                    if written<=0:raise OSError(errno.EIO,'WRITE_FAILED')
                    v=v[written:]
                if existing is not None:
                    os.fchmod(w,existing.st_mode&0o777)
                    os.fsync(w)
                    verify(fd,name,path,A['expected'])
                    publish_replace(w,fd,name)
                else:
                    os.fsync(w)
                    publish_new(w,fd,name)
                return {'ok':True,'version':fingerprint(fd,name,path)}
            finally:os.close(w)
        if op=='copy':
            target=A['target'];checked(target)
            if target==path or target.startswith(path+'/'):error('RECURSIVE_TARGET')
            version=verify_source(fd,name,path,A.get('expected'))
            df,dn=parent(target)
            try:
                if A.get('targetVersion') is not None:
                    verify(df,dn,target,A['targetVersion'])
                try:os.stat(dn,dir_fd=df,follow_symlinks=False)
                except FileNotFoundError:pass
                else:error('FILE_EXISTS')
                source=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if stat.S_ISREG(source.st_mode):
                    copy_regular_new(fd,name,df,dn,path,version)
                    return {'ok':True}
                if stat.S_ISDIR(source.st_mode):
                    copy_tree(fd,name,path,df,dn)
                    return {'ok':True}
                error('UNSAFE_FILE')
            finally:os.close(df)
        if op=='move':
            target=A['target'];checked(target)
            if target==path or target.startswith(path+'/'):error('RECURSIVE_TARGET')
            verify_source(fd,name,path,A.get('expected'))
            df,dn=parent(target)
            try:
                rename_entry(fd,name,df,dn,replace=False)
                try:os.fsync(fd);os.fsync(df)
                except OSError:error('FILE_RECOVERY_REQUIRED')
                return {'ok':True,'version':fingerprint(df,dn,target)}
            finally:os.close(df)
        if op=='delete':
            version=verify(fd,name,path,A.get('expected'))
            remove_tree(fd,name,path)
            return {'ok':True,'deleted':version}
        error('UNKNOWN_OPERATION')
    finally:os.close(fd)

try: print(json.dumps({'ok':True,'value':run()},ensure_ascii=True))
except Denied as e: print(json.dumps({'ok':False,'error':str(e)}))
except FileNotFoundError: print(json.dumps({'ok':False,'error':'FILE_NOT_FOUND'}))
except FileExistsError: print(json.dumps({'ok':False,'error':'FILE_EXISTS'}))
except OSError as e: print(json.dumps({'ok':False,'error':{28:'DISK_FULL',40:'SYMLINK_FORBIDDEN',20:'UNSAFE_DIRECTORY',13:'FILE_PERMISSION_DENIED'}.get(e.errno,'FILE_OPERATION_FAILED')}))
except Exception: print(json.dumps({'ok':False,'error':'INVALID_FILE_REQUEST'}))
finally:os.close(ROOT);os.close(locks)
