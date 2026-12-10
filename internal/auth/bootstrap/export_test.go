package bootstrap

import "time"

func (v *JWKSVerifier) SetNow(f func() time.Time) { v.now = f }
