// Expose the pinned fork's property request parser to the oracle.

package webdav

import (
	"bytes"
	"encoding/xml"
)

func SubscalePropfind(body []byte) (byte, []xml.Name) {
	p, _, err := readPropfind(bytes.NewReader(body))
	switch {
	case err != nil:
		return 0, nil
	case p.Allprop != nil:
		return 1, p.Include
	case p.Propname != nil:
		return 2, nil
	default:
		return 4, p.Prop
	}
}

func SubscaleProppatch(body []byte) (byte, []xml.Name) {
	patches, _, err := readProppatch(bytes.NewReader(body))
	if err != nil {
		return 0, nil
	}
	var names []xml.Name
	for _, patch := range patches {
		for _, prop := range patch.Props {
			names = append(names, prop.XMLName)
		}
	}
	return 8, names
}

func SubscaleLockInfo(body []byte) (int, string) {
	li, status, _ := readLockInfo(bytes.NewReader(body))
	return status, li.Owner.InnerXML
}
