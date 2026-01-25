package impersonate

var (
	ownedByProfile = []string{
		"User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "Upgrade-Insecure-Requests", "Priority",
		"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest",
		"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
	}
	ownedOnPost = []string{"Cache-Control", "Pragma"}
)

func owned(method string) []string {
	if method == "POST" {
		return append(append([]string{}, ownedByProfile...), ownedOnPost...)
	}
	return ownedByProfile
}
