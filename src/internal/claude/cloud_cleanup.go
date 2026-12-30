package claude

import (
	"github.com/cpa-awsquick/cpa-awsquick/internal/cloudcleanup"
)

const cloudCleanupPurgeInterval = cloudcleanup.PurgeInterval

type cloudCleanupJob = cloudcleanup.Job
type cloudSessionCleaner = cloudcleanup.Cleaner

func isSafeCloudSessionID(id string) bool {
	return cloudcleanup.IsSafeSessionID(id)
}

func newCloudSessionCleaner(exec *Executor) *cloudSessionCleaner {
	deps := cloudcleanup.Deps{}
	if exec != nil {
		deps = cloudcleanup.Deps{
			CfgStore: exec.cfgStore,
			AuthMgr:  exec.authMgr,
			IsQuiescing: func() bool {
				exec.lifeMu.Lock()
				defer exec.lifeMu.Unlock()
				return exec.quiescing
			},
			LogWarn: exec.logWarn,
			LogInfo: exec.logInfo,
		}
	}
	return cloudcleanup.New(deps)
}
