//go:build !plan9

package sftp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/fserrors"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fs/object"
	"github.com/rclone/rclone/fstest"
	"github.com/rclone/rclone/lib/readers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// newMemFs starts an SFTP server backed by an in-memory filesystem and
// returns an Fs connected to it with the options in m added
func newMemFs(ctx context.Context, t *testing.T, m configmap.Simple) *Fs {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	config.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	handlers := sftp.InMemHandler()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMemConn(conn, config, handlers)
		}
	}()

	m["host"] = "127.0.0.1"
	m["port"] = strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	m["user"] = "rclone"
	m["pass"] = obscure.MustObscure("rclone")
	m["shell_type"] = shellTypeNotSupported
	m["known_hosts_file"] = "none"
	ri, err := fs.Find("sftp")
	require.NoError(t, err)
	f, err := NewFs(ctx, "TestSFTPLinks", "", fs.ConfigMap(ri.Prefix, ri.Options, "", m))
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.(*Fs).Shutdown(context.Background()) })
	return f.(*Fs)
}

// serveMemConn answers the sftp subsystem on conn and refuses
// everything else
func serveMemConn(conn net.Conn, config *ssh.ServerConfig, handlers sftp.Handlers) {
	defer func() { _ = conn.Close() }()
	_, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = channel.Close() }()
			for req := range requests {
				ok := req.Type == "subsystem" && len(req.Payload) > 4 && string(req.Payload[4:]) == "sftp"
				_ = req.Reply(ok, nil)
				if ok {
					_ = sftp.NewRequestServer(channel, handlers).Serve()
					return
				}
			}
		}()
	}
}

// memClient returns an sftp client on f's server to arrange and check
// the files behind f's back
func memClient(ctx context.Context, t *testing.T, f *Fs) *sftp.Client {
	t.Helper()
	c, err := f.getSftpConnection(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { f.putSftpConnection(&c, nil) })
	return c.sftpClient
}

func writeMemFile(t *testing.T, c *sftp.Client, path, content string) {
	t.Helper()
	out, err := c.Create(path)
	require.NoError(t, err)
	_, err = out.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, out.Close())
}

// putLink writes target as a translated link object (name + ".rclonelink") on f
func putLink(ctx context.Context, f fs.Fs, name, target string) (fs.Object, error) {
	in := bytes.NewBufferString(target)
	src := object.NewStaticObjectInfo(name+fs.LinkSuffix, fstest.Time("2001-02-03T04:05:10Z"), int64(len(target)), true, nil, nil)
	return f.Put(ctx, in, src)
}

func readObject(ctx context.Context, t *testing.T, o fs.Object, options ...fs.OpenOption) string {
	t.Helper()
	in, err := o.Open(ctx, options...)
	require.NoError(t, err)
	contents, err := io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	return string(contents)
}

func listSizes(ctx context.Context, t *testing.T, f *Fs) map[string]int64 {
	t.Helper()
	entries, err := f.List(ctx, "")
	require.NoError(t, err)
	sizes := map[string]int64{}
	for _, entry := range entries {
		sizes[entry.Remote()] = entry.Size()
	}
	return sizes
}

func TestLinksListSymlinksAsTranslatedObjects(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{"links": "true"})
	c := memClient(ctx, t, f)
	writeMemFile(t, c, f.remotePath("file.txt"), "hello")
	require.NoError(t, c.Symlink("file.txt", f.remotePath("link.txt")))
	require.NoError(t, c.Symlink("/nowhere/at/all", f.remotePath("dangling")))

	assert.Equal(t, map[string]int64{
		"file.txt":                 5,
		"link.txt" + fs.LinkSuffix: 8,
		"dangling" + fs.LinkSuffix: 15,
	}, listSizes(ctx, t, f))

	o, err := f.NewObject(ctx, "link.txt"+fs.LinkSuffix)
	require.NoError(t, err)
	assert.Equal(t, int64(8), o.Size())
	assert.True(t, o.Storable())
	assert.Equal(t, "file.txt", readObject(ctx, t, o))
	assert.Equal(t, "le", readObject(ctx, t, o, &fs.RangeOption{Start: 2, End: 3}))
	assert.Equal(t, "", readObject(ctx, t, o, &fs.SeekOption{Offset: 100}))

	_, err = f.NewObject(ctx, "link.txt")
	assert.Equal(t, fs.ErrorObjectNotFound, err)
	_, err = f.NewObject(ctx, "file.txt"+fs.LinkSuffix)
	assert.Equal(t, fs.ErrorObjectNotFound, err)
}

func TestLinksFollowedWithoutTranslation(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{})
	c := memClient(ctx, t, f)
	writeMemFile(t, c, f.remotePath("file.txt"), "hello")
	require.NoError(t, c.Symlink("file.txt", f.remotePath("link.txt")))

	assert.Equal(t, map[string]int64{
		"file.txt": 5,
		"link.txt": 5,
	}, listSizes(ctx, t, f))
}

func TestLinksTurnedOnByGlobalFlag(t *testing.T) {
	ctx, ci := fs.AddConfig(context.Background())
	ci.Links = true
	f := newMemFs(ctx, t, configmap.Simple{})
	assert.True(t, f.opt.TranslateSymlinks)
}

func TestLinksPutCreatesAndReplacesSymlink(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{"links": "true"})
	c := memClient(ctx, t, f)
	writeMemFile(t, c, f.remotePath("file.txt"), "hello")

	o, err := putLink(ctx, f, "new.txt", "file.txt")
	require.NoError(t, err)
	assert.Equal(t, "new.txt"+fs.LinkSuffix, o.Remote())
	assert.Equal(t, int64(8), o.Size())
	target, err := c.ReadLink(f.remotePath("new.txt"))
	require.NoError(t, err)
	assert.Equal(t, "file.txt", target)

	_, err = putLink(ctx, f, "new.txt", "../elsewhere.txt")
	require.NoError(t, err)
	target, err = c.ReadLink(f.remotePath("new.txt"))
	require.NoError(t, err)
	assert.Equal(t, "../elsewhere.txt", target)

	// A regular file in the way is replaced by the symlink
	writeMemFile(t, c, f.remotePath("was-a-file.txt"), "contents")
	_, err = putLink(ctx, f, "was-a-file.txt", "file.txt")
	require.NoError(t, err)
	info, err := c.Lstat(f.remotePath("was-a-file.txt"))
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink)
}

func TestLinksRemoveAndSetModTimeLeaveTheTargetAlone(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{"links": "true"})
	c := memClient(ctx, t, f)
	writeMemFile(t, c, f.remotePath("file.txt"), "hello")

	// Setting the time through a dangling symlink would create its target
	dangling, err := putLink(ctx, f, "dangling", f.remotePath("missing.txt"))
	require.NoError(t, err)
	require.NoError(t, dangling.SetModTime(ctx, fstest.Time("2011-12-13T14:15:16Z")))
	_, err = c.Lstat(f.remotePath("missing.txt"))
	assert.True(t, os.IsNotExist(err), "setting the time created the target: %v", err)

	o, err := putLink(ctx, f, "link.txt", "file.txt")
	require.NoError(t, err)
	require.NoError(t, o.Remove(ctx))
	_, err = c.Lstat(f.remotePath("link.txt"))
	assert.True(t, os.IsNotExist(err), "symlink still there: %v", err)
	_, err = c.Stat(f.remotePath("file.txt"))
	assert.NoError(t, err)
}

func TestLinksMoveRenamesTheSymlink(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{"links": "true"})
	c := memClient(ctx, t, f)
	o, err := putLink(ctx, f, "link.txt", "file.txt")
	require.NoError(t, err)

	_, err = f.Move(ctx, o, "moved.txt")
	assert.Equal(t, fs.ErrorCantMove, err)

	moved, err := f.Move(ctx, o, "sub/moved.txt"+fs.LinkSuffix)
	require.NoError(t, err)
	assert.Equal(t, "sub/moved.txt"+fs.LinkSuffix, moved.Remote())
	target, err := c.ReadLink(f.remotePath("sub/moved.txt"))
	require.NoError(t, err)
	assert.Equal(t, "file.txt", target)
	_, err = c.Lstat(f.remotePath("link.txt"))
	assert.True(t, os.IsNotExist(err), "symlink still at the old name: %v", err)
}

func TestLinksHashTheTarget(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{"links": "true"})
	o, err := putLink(ctx, f, "link.txt", "file.txt")
	require.NoError(t, err)

	_, err = o.Hash(ctx, hash.MD5)
	assert.ErrorIs(t, err, hash.ErrUnsupported)

	hashes := hash.NewHashSet(hash.MD5)
	f.cachedHashes = &hashes
	sum := md5.Sum([]byte("file.txt"))
	got, err := o.Hash(ctx, hash.MD5)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(sum[:]), got)
	_, err = o.Hash(ctx, hash.SHA1)
	assert.ErrorIs(t, err, hash.ErrUnsupported)
}

func TestLinksTargetTooLong(t *testing.T) {
	ctx := context.Background()
	f := newMemFs(ctx, t, configmap.Simple{"links": "true"})
	c := memClient(ctx, t, f)

	// A source which never ends, so the read must be bounded
	src := object.NewStaticObjectInfo("big"+fs.LinkSuffix, time.Now(), -1, true, nil, nil)
	in := readers.NewCountingReader(readers.NewPatternReader(1 << 40))
	_, err := f.Put(ctx, in, src)
	require.ErrorIs(t, err, errLinkTargetTooLong)
	assert.True(t, fserrors.IsNoRetryError(err))
	assert.LessOrEqual(t, in.BytesRead(), uint64(maxLinkTargetSize+1), "read more of the body than needed")

	_, err = c.Lstat(f.remotePath("big"))
	assert.True(t, os.IsNotExist(err), "nothing should be created for a refused symlink")
}
