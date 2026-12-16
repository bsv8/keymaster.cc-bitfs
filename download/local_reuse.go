package download

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	masterseed "github.com/bsv8/MasterSeed"

	"github.com/bsv8/keymaster.cc-bitfs/store"
	"github.com/bsv8/keymaster.cc-download-scheduler/scheduler"
)

// localFileInfo 从验收后的 Seed 和暂存键恢复下载进度。
type localFileInfo struct {
	BlockHashes       []string
	ReusedBlockHashes []string
}

// sharedSchedulers 在进程内按配置复用调度器实例：同一配置的多个任务共用
// 一个实例；配置变化时新建，不影响已创建任务（配置已复制进快照）。
var sharedSchedulers = struct {
	sync.Mutex
	instances map[scheduler.Config]*scheduler.Scheduler
}{instances: make(map[scheduler.Config]*scheduler.Scheduler)}

func sharedScheduler(limits scheduler.Config) (*scheduler.Scheduler, error) {
	sharedSchedulers.Lock()
	defer sharedSchedulers.Unlock()
	if sched, ok := sharedSchedulers.instances[limits]; ok {
		return sched, nil
	}
	sched, err := scheduler.New(limits)
	if err != nil {
		return nil, err
	}
	sharedSchedulers.instances[limits] = sched
	return sched, nil
}

// readLocalFile 只查暂存键，已付款内容不重复验货。
func readLocalFile(workStore store.Repository, expected string) (localFileInfo, bool, error) {
	if workStore == nil {
		return localFileInfo{}, false, nil
	}
	seed, err := workStore.Load("staging/seed")
	if errors.Is(err, fs.ErrNotExist) {
		return localFileInfo{}, false, nil
	}
	if err != nil {
		return localFileInfo{}, false, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(seed)) != expected {
		return localFileInfo{}, false, errors.New("bitfs: staged Seed hash mismatch")
	}
	if len(seed)%masterseed.DigestSize != 0 {
		return localFileInfo{}, false, fmt.Errorf("bitfs: invalid Seed length %d", len(seed))
	}
	blockCount := uint64(len(seed)) / uint64(masterseed.DigestSize)
	info := localFileInfo{
		BlockHashes: make([]string, 0, blockCount),
	}
	seenReuse := map[string]bool{}
	for index := uint64(0); index < blockCount; index++ {
		hash, err := masterseed.ReadBlockHash(context.Background(), bytes.NewReader(seed), uint64(len(seed)), index)
		if err != nil {
			return localFileInfo{}, false, err
		}
		hashHex := hex.EncodeToString(hash.Bytes())
		info.BlockHashes = append(info.BlockHashes, hashHex)
		if seenReuse[hashHex] {
			continue
		}
		present, err := workStore.Exists("staging/" + hashHex)
		if err != nil {
			return localFileInfo{}, false, err
		}
		if !present {
			continue
		}
		seenReuse[hashHex] = true
		info.ReusedBlockHashes = append(info.ReusedBlockHashes, hashHex)
	}
	return info, true, nil
}
