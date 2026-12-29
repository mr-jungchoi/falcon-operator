package internalErrors

import (
	"errors"
)

var (
	ErrFalconSecretNotEnabled              = errors.New("falconSecret is not enabled; set the Falcon API credentials in a Secret in installNamespace and enable falconSecret")
	ErrMissingFalconAPICredentialsInSecret = errors.New("missing Falcon API credentials in falcon secret")
	ErrMissingFalconCIDInSecret            = errors.New("missing Falcon CID in falcon secret")
)
