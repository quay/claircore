package alma

import (
	"context"
	"fmt"
	"net/url"

	"github.com/quay/claircore"
	"github.com/quay/claircore/libvuln/driver"
	"github.com/quay/claircore/pkg/ovalutil"
)

//doc:url updater
const feedURL = "https://security.almalinux.org/oval/org.almalinux.alsa-%s.xml.bz2"

type updater struct {
	ovalutil.Fetcher
	dist *claircore.Distribution
}

func (u *updater) Name() string { return "alma-" + u.dist.VersionID }

// UpdaterSet returns an updater for each supported AlmaLinux OVAL stream.
// To opt in, pass the returned set's Updaters to libvuln.Options.Updaters
// and a Matcher to libvuln.Options.Matchers.
//
// AffectedManifests does not currently support AlmaLinux.
func UpdaterSet(_ context.Context) (driver.UpdaterSet, error) {
	set := driver.NewUpdaterSet()
	for _, major := range []string{"8", "9", "10"} {
		uri, err := url.Parse(fmt.Sprintf(feedURL, major))
		if err != nil {
			return set, err
		}
		u := &updater{
			Fetcher: ovalutil.Fetcher{URL: uri, Compression: ovalutil.CompressionBzip2},
			dist:    &claircore.Distribution{DID: distroID, Name: "AlmaLinux", Version: major, VersionID: major},
		}
		if err := set.Add(u); err != nil {
			return set, err
		}
	}
	return set, nil
}
