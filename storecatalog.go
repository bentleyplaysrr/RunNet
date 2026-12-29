package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"
)

// Port of store_catalog.py: read-only projection of the served 2025
// storefront catalog (static/storefronts/sf3-2025.json plus the matching
// custom-avatar-item export). Process-wide caches mirror python _CACHE /
// _CUSTOM_CACHE / _CUSTOM_ASSETS (set once, never invalidated).

const (
	storeCatalogAsset = "storefronts/sf3-2025.json"
	storeCustomAsset  = "customAvatarItems/sf3-2025.json"
	storeRowSize      = 50
)

// storeUnsellableRarity mirrors UNSELLABLE_RARITIES = {-1}.
const storeUnsellableRarity = -1

type storeRowRule struct {
	kind            string
	words           []string
	rarity          int
	hasRarity       bool
	subscribersOnly bool
}

var storeRowRules = map[string]storeRowRule{
	"skinsitem":        {kind: "skin"},
	"skinsitems":       {kind: "skin"},
	"headwearitems":    {kind: "avatar", words: []string{"hat"}},
	"topsitems":        {kind: "avatar", words: []string{"shirt", "jacket", "dress"}},
	"handsitems":       {kind: "avatar", words: []string{"glove", "hand", "wrist"}},
	"hairitems":        {kind: "avatar", words: []string{"hair"}},
	"facialhairitems":  {kind: "avatar", words: []string{"beard", "mustache"}},
	"waistitems":       {kind: "avatar", words: []string{"belt"}},
	"accessoriesitems": {kind: "avatar", words: []string{"earrings", "hearing aids"}},
	"footwearitems":    {kind: "avatar", words: []string{"shoes", "sneakers", "sandals", "boots"}},
	"bottomsitems":     {kind: "avatar", words: []string{"pants", "shorts"}},
	"shoulderitems":    {kind: "avatar", words: []string{"quiver", "backpack", "sword"}},
	"hairdyeitem":      {kind: "avatar", words: []string{"hair dye"}},
	"consumablesitems": {kind: "consumable"},
	"fivestaritem":     {kind: "avatar", rarity: 50, hasRarity: true},
}

var storeDefaultRowRule = storeRowRule{kind: "avatar"}

var (
	storeEntriesCache      []Obj
	storeEntriesOnce       sync.Once
	storeCustomCache       []Obj
	storeCustomOnce        sync.Once
	storeCustomAssetsCache Obj
	storeCustomAssetsOnce  sync.Once
)

// store_text mirrors python _text: stripped string, else "".
func store_text(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// store_int mirrors python _int: bool/None -> default, else
// int(str(value).strip()) with default on failure. Unlike AsInt, bool is
// the default (not 1/0) and "3.5"/3.5-style values fail like python.
func store_int(v any, def int) int {
	if v == nil {
		return def
	}
	if _, ok := v.(bool); ok {
		return def
	}
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case json.Number:
		s = t.String()
	case int:
		s = strconv.Itoa(t)
	case int64:
		s = strconv.FormatInt(t, 10)
	case uint64:
		s = strconv.FormatUint(t, 10)
	case float64:
		s = AsStr(t) // python str(float), e.g. "3.0" -> unparseable -> def
	default:
		return def // str(list/dict) is never a plain integer
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return def
	}
	return int(n)
}

// store_pyInt reports whether v is a python int (JSON number without
// '.'/'e', Go int/int64), excluding bool/float/str.
func store_pyInt(v any) (int, bool) {
	switch t := v.(type) {
	case int:
		return t, true
	case int64:
		return int(t), true
	case json.Number:
		s := t.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		if n, err := t.Int64(); err == nil {
			return int(n), true
		}
		return AsInt(t, 0), true
	default:
		return 0, false
	}
}

// store_in01 mirrors python `v in (0, 1)` (== comparison, so bool counts:
// False == 0 and True == 1).
func store_in01(v any) bool {
	switch t := v.(type) {
	case bool:
		return true
	case int:
		return t == 0 || t == 1
	case int64:
		return t == 0 || t == 1
	case float64:
		return t == 0 || t == 1
	case json.Number:
		f, err := t.Float64()
		return err == nil && (f == 0 || f == 1)
	default:
		return false
	}
}

func store_kind(gift Obj) string {
	if store_text(gift["ConsumableItemDesc"]) != "" {
		return "consumable"
	}
	if Truthy(gift["EquipmentItemId"]) || store_text(gift["EquipmentPrefabName"]) != "" {
		return "skin"
	}
	if store_in01(gift["AvatarItemType"]) || Truthy(gift["AvatarItemId"]) || store_text(gift["CustomAvatarItemId"]) != "" {
		return "avatar"
	}
	return "other"
}

func store_tokenPrice(listing Obj) int {
	prices := AsArr(listing["Prices"])
	if prices == nil {
		return 0
	}
	for _, p := range prices {
		if price, ok := p.(Obj); ok && store_int(price["CurrencyType"], 0) == 2 {
			return store_int(price["Price"], 0)
		}
	}
	return 0
}

// StoreEntries returns every catalog row from the served 2025 store,
// projected once and cached, mirroring recflare's catalog load: avatar items,
// skins, consumables (first listing only) and custom avatar items, skipping
// loot boxes, token bundles and unknown rows.
func StoreEntries() []Obj {
	storeEntriesOnce.Do(func() {
		result := []Obj{}
		seen := map[string]bool{}
		if raw, ok := ReadStatic(storeCatalogAsset); ok && len(raw) > 0 {
			if v, err := DecodeJSONBytes(raw); err == nil {
				if catalog, isObj := v.(Obj); isObj {
					if items := AsArr(catalog["StoreItems"]); items != nil {
						for _, item := range items {
							listing, isObj := item.(Obj)
							if !isObj {
								continue
							}
							catalogID, isInt := store_pyInt(listing["PurchasableItemId"])
							if !isInt {
								continue
							}
							gift := AsObj(listing["GiftDrop"])
							if gift == nil {
								gift = Obj{}
							}
							if Truthy(gift["IsQuery"]) || store_int(gift["Currency"], 0) > 0 {
								continue
							}
							key := ""
							kind := ""
							if desc := store_text(gift["AvatarItemDesc"]); desc != "" {
								key, kind = "avatar:"+desc, "avatar"
							} else if desc := store_text(gift["ConsumableItemDesc"]); desc != "" {
								key, kind = "consumable:"+desc, "consumable"
							} else if guid := store_text(gift["EquipmentModificationGuid"]); guid != "" {
								key, kind = "skin:"+guid, "skin"
							} else if id := store_text(gift["CustomAvatarItemId"]); id != "" {
								key, kind = "custom:"+id, "avatar"
							} else {
								continue
							}
							if seen[key] {
								continue
							}
							seen[key] = true
							result = append(result, Obj{
								"catalog_id":            catalogID,
								"kind":                  kind,
								"name":                  store_text(gift["FriendlyName"]),
								"rarity":                store_int(gift["Rarity"], 0),
								"price":                 store_tokenPrice(listing),
								"subscribers_only":      Truthy(gift["SubscribersOnly"]),
								"custom_avatar_item_id": store_text(gift["CustomAvatarItemId"]),
								"gift":                  gift,
								"listing":               listing,
							})
						}
					}
				}
			}
		}
		storeEntriesCache = result
	})
	return storeEntriesCache
}

func store_matches(entry Obj, rule storeRowRule) bool {
	if AsStr(entry["kind"]) != rule.kind {
		return false
	}
	rarity := AsInt(entry["rarity"], 0)
	if rarity == storeUnsellableRarity {
		return false
	}
	if rule.hasRarity && rarity != rule.rarity {
		return false
	}
	if rule.subscribersOnly && !Truthy(entry["subscribers_only"]) {
		return false
	}
	if len(rule.words) == 0 {
		return true
	}
	name := Casefold(AsStr(entry["name"]))
	for _, w := range rule.words {
		if strings.Contains(name, Casefold(w)) {
			return true
		}
	}
	return false
}

// NewPyRandomUint64 seeds like random.Random(uint64_seed). CPython
// init_by_array takes the little-endian 32-bit words of abs(seed)
// (trimmed; [0] for zero) — for a seed >= 2^63 that is [low32, high32],
// which NewPyRandom(int64) cannot express (its s=-s breaks on the
// negative wrap). Same package, so reuse the MT state/initGenrand here.
func NewPyRandomUint64(seed uint64) *PyRandom {
	r := &PyRandom{idx: mtN + 1}
	r.storeSeedUint64(seed)
	return r
}

func (r *PyRandom) storeSeedUint64(seed uint64) {
	var key []uint32
	if seed == 0 {
		key = []uint32{0}
	} else {
		for s := seed; s > 0; s >>= 32 {
			key = append(key, uint32(s&0xffffffff))
		}
	}
	r.initGenrand(19650218)
	i, j := 1, 0
	for k := mtN; k > 0; k-- {
		r.mt[i] = (r.mt[i] ^ ((r.mt[i-1] ^ (r.mt[i-1] >> 30)) * 1664525)) + key[j] + uint32(j)
		i++
		j++
		if i >= mtN {
			r.mt[0] = r.mt[mtN-1]
			i = 1
		}
		if j >= len(key) {
			j = 0
		}
	}
	for k := mtN - 1; k > 0; k-- {
		r.mt[i] = (r.mt[i] ^ ((r.mt[i-1] ^ (r.mt[i-1] >> 30)) * 1566083941)) - uint32(i)
		i++
		if i >= mtN {
			r.mt[0] = r.mt[mtN-1]
			i = 1
		}
	}
	r.mt[0] = 0x80000000
	r.idx = mtN
}

func store_draw(candidates []Obj, slug string) []Obj {
	if len(candidates) <= storeRowSize {
		return candidates
	}
	sum := sha256.Sum256([]byte(Casefold(slug)))
	seed := binary.BigEndian.Uint64(sum[:8])
	idx := NewPyRandomUint64(seed).SampleIndices(len(candidates), storeRowSize)
	out := make([]Obj, 0, storeRowSize)
	for _, i := range idx {
		out = append(out, candidates[i])
	}
	return out
}

// StoreRowEntries returns the catalog rows backing one store carousel slug.
func StoreRowEntries(slug string) []Obj {
	rule, ok := storeRowRules[Casefold(slug)]
	if !ok {
		rule = storeDefaultRowRule
	}
	candidates := []Obj{}
	for _, entry := range StoreEntries() {
		if store_matches(entry, rule) {
			candidates = append(candidates, entry)
		}
	}
	return store_draw(candidates, slug)
}

// PurchasableRow returns bare PurchasableItemId strings for a store row.
func PurchasableRow(slug string) []string {
	out := []string{}
	for _, entry := range StoreRowEntries(slug) {
		out = append(out, strconv.Itoa(AsInt(entry["catalog_id"], 0)))
	}
	return out
}

// CustomItemRow returns "1.<guid>" composite ids for a Generic store row.
func CustomItemRow(slug string) []string {
	out := []string{}
	for _, entry := range StoreRowEntries(slug) {
		if id := AsStr(entry["custom_avatar_item_id"]); id != "" {
			out = append(out, "1."+id)
		}
	}
	return out
}

// StoreListings returns the requested listings verbatim, in request
// order, without repeats.
func StoreListings(ids []any) []any {
	byID := map[int]any{}
	for _, entry := range StoreEntries() {
		byID[AsInt(entry["catalog_id"], 0)] = entry["listing"]
	}
	result := []any{}
	seen := map[int]bool{}
	for _, v := range ids {
		catalogID := store_int(v, -1)
		if seen[catalogID] {
			continue
		}
		listing, ok := byID[catalogID]
		if !ok {
			continue
		}
		seen[catalogID] = true
		result = append(result, listing)
	}
	return result
}

func store_customAssets() Obj {
	storeCustomAssetsOnce.Do(func() {
		result := Obj{}
		if raw, ok := ReadStatic(storeCustomAsset); ok && len(raw) > 0 {
			if v, err := DecodeJSONBytes(raw); err == nil {
				if rows := AsArr(v); rows != nil {
					for _, rv := range rows {
						row, isObj := rv.(Obj)
						if !isObj {
							continue
						}
						if id := store_text(row["CustomAvatarItemId"]); id != "" {
							result[id] = row
						}
					}
				}
			}
		}
		storeCustomAssetsCache = result
	})
	return storeCustomAssetsCache
}

// ServedCustomSave projects a CAI save for clients: blank PC hashes,
// optionally select Quest bundles. Shallow copy like python dict(save).
func ServedCustomSave(save Obj, quest bool) Obj {
	result := Obj{}
	for k, v := range save {
		result[k] = v
	}
	for _, key := range []string{"UnityAssetHash", "UnityAsset2Hash", "QuestUnityAssetHash", "QuestUnityAsset2Hash"} {
		if _, ok := result[key].(string); ok {
			result[key] = ""
		}
	}
	if quest {
		if s, ok := result["UnityAsset"].(string); ok && s != "" && !strings.HasPrefix(s, "quest/") {
			result["UnityAsset"] = "quest/" + s
		}
		if s, ok := result["UnityAsset2"].(string); ok && s != "" && !strings.HasPrefix(s, "quest/") {
			result["UnityAsset2"] = "quest/" + s
		}
	}
	return result
}

// store_customTicketCurrencies mirrors storefrontCurrencies: items the
// storefronts sell only for a non-token currency (ticket rewards).
func store_customTicketCurrencies() map[string]Obj {
	tokens := map[string]bool{}
	other := map[string]Obj{}
	for _, path := range StaticGlobJSON("storefronts") {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		v, err := DecodeJSONBytes(data)
		if err != nil {
			continue
		}
		catalog := AsObj(v)
		if catalog == nil {
			continue
		}
		for _, raw := range AsArr(catalog["StoreItems"]) {
			item := AsObj(raw)
			if item == nil {
				continue
			}
			drop := AsObj(item["GiftDrop"])
			if drop == nil {
				continue
			}
			info := AsObj(AsObj(drop["AvatarItemInfo"]))
			if info == nil {
				continue
			}
			id, ok := info["DownloadableAvatarItemId"].(string)
			if !ok || id == "" {
				continue
			}
			key := strings.ToLower(id)
			for _, p := range AsArr(item["Prices"]) {
				po := AsObj(p)
				if po == nil {
					continue
				}
				currency := store_int(po["CurrencyType"], 0)
				if currency == 2 {
					tokens[key] = true
				} else if _, exists := other[key]; !exists {
					other[key] = Obj{"currency": currency, "price": store_int(po["Price"], 0)}
				}
			}
		}
	}
	for key := range tokens {
		delete(other, key)
	}
	return other
}

var (
	storeSoldAvatarOnce  sync.Once
	storeSoldAvatarDescs map[string]bool
)

// StoreSoldAvatarDescs returns the AvatarItemDesc values sold for a non-zero
// price in any served storefront. Default avatar items must not include these.
func StoreSoldAvatarDescs() map[string]bool {
	storeSoldAvatarOnce.Do(func() {
		sold := map[string]bool{}
		for _, path := range StaticGlobJSON("storefronts") {
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			v, err := DecodeJSONBytes(data)
			if err != nil {
				continue
			}
			catalog := AsObj(v)
			if catalog == nil {
				continue
			}
			for _, raw := range AsArr(catalog["StoreItems"]) {
				item := AsObj(raw)
				if item == nil {
					continue
				}
				drop := AsObj(item["GiftDrop"])
				if drop == nil {
					continue
				}
				desc, ok := drop["AvatarItemDesc"].(string)
				if !ok || desc == "" {
					continue
				}
				for _, p := range AsArr(item["Prices"]) {
					po := AsObj(p)
					if po != nil && store_int(po["Price"], 0) > 0 {
						sold[desc] = true
						break
					}
				}
			}
		}
		storeSoldAvatarDescs = sold
	})
	return storeSoldAvatarDescs
}

func store_prefixThumbnail(name any) any {
	s, ok := name.(string)
	if !ok || s == "" {
		return name
	}
	if strings.HasPrefix(s, "avatar/") {
		return s
	}
	return "avatar/" + s
}

func store_normalizeCustomRec(raw Obj, currencies map[string]Obj) Obj {
	rec := CloneObj(raw)
	delete(rec, "PurchaseInfo")
	rec["CreatorAccountId"] = 1
	if saves, ok := rec["CurrentSaves"].([]any); ok {
		out := make([]any, 0, len(saves))
		for _, sv := range saves {
			save := AsObj(sv)
			if save == nil {
				out = append(out, sv)
				continue
			}
			ns := CloneObj(save)
			if name, exists := ns["ThumbnailFileName"]; exists {
				ns["ThumbnailFileName"] = store_prefixThumbnail(name)
			}
			for _, key := range []string{"UnityAssetHash", "UnityAsset2Hash"} {
				if val, exists := ns[key]; exists {
					if _, isStr := val.(string); isStr {
						ns[key] = ""
					}
				}
			}
			out = append(out, ns)
		}
		rec["CurrentSaves"] = out
	} else if _, exists := rec["CurrentSaves"]; !exists {
		rec["CurrentSaves"] = []any{}
	}
	if _, exists := rec["Tags"]; !exists {
		rec["Tags"] = []any{}
	}
	if _, exists := rec["CustomBadgeMetadata"]; !exists {
		rec["CustomBadgeMetadata"] = nil
	}
	rec["RankingContext"] = nil
	rec["PurchaseInfo"] = nil
	id := strings.ToLower(store_text(rec["CustomAvatarItemId"]))
	if cur, ok := currencies[id]; ok {
		rec["PurchaseCurrencyType"] = cur["currency"]
		rec["Price"] = cur["price"]
	} else {
		rec["PurchaseCurrencyType"] = 2
	}
	return rec
}

var (
	storeCustomMapCache map[string]Obj
	storeCustomMapOnce  sync.Once
)

func store_customDB() (map[string]Obj, []string) {
	storeCustomMapOnce.Do(func() {
		currencies := store_customTicketCurrencies()
		found := map[string]Obj{}
		order := []string{}
		addFile := func(key string, overwrite bool) {
			raw, ok := ReadStatic(key)
			if !ok || len(raw) == 0 {
				return
			}
			v, err := DecodeJSONBytes(raw)
			if err != nil {
				return
			}
			rows := AsArr(v)
			if rows == nil {
				if o := AsObj(v); o != nil {
					rows = AsArr(o["Results"])
				}
			}
			for _, rv := range rows {
				row := AsObj(rv)
				if row == nil {
					continue
				}
				id := store_text(row["CustomAvatarItemId"])
				if id == "" {
					continue
				}
				key := strings.ToLower(id)
				if _, exists := found[key]; exists && !overwrite {
					continue
				}
				if _, exists := found[key]; !exists {
					order = append(order, key)
				}
				found[key] = store_normalizeCustomRec(row, currencies)
			}
		}
		// The first-party exports are the richer, current records; the old
		// 2025 export fills any GUID the newer files do not carry.
		addFile("db/2025-1-cai.json", true)
		addFile("db/studio87-extras.json", true)
		addFile(storeCustomAsset, false)
		storeCustomMapCache = found
		storeCustomOrder = order
		items := make([]Obj, 0, len(order))
		for _, key := range order {
			items = append(items, found[key])
		}
		storeCustomCache = items
	})
	return storeCustomMapCache, storeCustomOrder
}

var storeCustomOrder []string

// store_syntheticCustomItem builds a storefront-backed record for a GUID when
// the custom-item exports do not carry it.
func store_syntheticCustomItem(wanted string) Obj {
	var entry Obj
	for _, row := range StoreEntries() {
		if AsStr(row["custom_avatar_item_id"]) == wanted {
			entry = row
			break
		}
	}
	if entry == nil {
		return nil
	}
	gift := AsObj(entry["gift"])
	if gift == nil {
		gift = Obj{}
	}
	listing := AsObj(entry["listing"])
	if listing == nil {
		listing = Obj{}
	}
	source := AsObj(store_customAssets()[wanted])
	if source == nil {
		source = Obj{}
	}
	created := store_text(listing["AvailableAt"])
	if created == "" {
		created = store_text(source["CreatedAt"])
	}
	if created == "" {
		created = "2025-01-01T00:00:00Z"
	}
	description := store_text(gift["Tooltip"])
	if description == "" {
		description = store_text(source["Description"])
	}
	var baseAvatarItemID any
	if n, ok := store_pyInt(source["BaseAvatarItemId"]); ok {
		baseAvatarItemID = n
	}
	var baseAvatarItemColor any
	if s, ok := source["BaseAvatarItemColor"].(string); ok {
		baseAvatarItemColor = s
	}
	var designFilename any
	if s, ok := source["DesignFilename"].(string); ok {
		designFilename = s
	}
	var thumbnail any
	if t := store_text(gift["ThumbnailImageName"]); t != "" {
		thumbnail = t
	} else if t := store_text(source["ThumbnailImageFilename"]); t != "" {
		thumbnail = t
	}
	modifiedAt := store_text(listing["AvailableAt"])
	if modifiedAt == "" {
		modifiedAt = store_text(source["ModifiedAt"])
	}
	if modifiedAt == "" {
		modifiedAt = created
	}
	outfitType := store_int(source["OutfitType"], 101)
	if outfitType == 0 {
		outfitType = 101
	}
	currentSaves := []any{}
	if arr := AsArr(source["CurrentSaves"]); arr != nil {
		for _, sv := range arr {
			if so, ok := sv.(Obj); ok {
				currentSaves = append(currentSaves, ServedCustomSave(so, false))
			} else {
				currentSaves = append(currentSaves, sv)
			}
		}
	}
	tags := []any{}
	if arr := AsArr(source["Tags"]); arr != nil {
		tags = arr
	}
	return Obj{
		"CustomAvatarItemId":     wanted,
		"CreatorAccountId":       1,
		"Name":                   entry["name"],
		"Description":            description,
		"Price":                  entry["price"],
		"Accessibility":          store_int(source["Accessibility"], 1),
		"ForceCannotPublish":     Truthy(source["ForceCannotPublish"]),
		"IsFeatured":             Truthy(listing["IsFeatured"]),
		"IsRecRoomApproved":      true,
		"BaseAvatarItemId":       baseAvatarItemID,
		"BaseAvatarItemColor":    baseAvatarItemColor,
		"DesignFilename":         designFilename,
		"ThumbnailImageFilename": thumbnail,
		"CreatedAt":              created,
		"ModifiedAt":             modifiedAt,
		"PreviewOrientation":     store_int(source["PreviewOrientation"], 0),
		"OutfitType":             outfitType,
		"CurrentSaves":           currentSaves,
		"Tags":                   tags,
		"CustomBadgeMetadata":    source["CustomBadgeMetadata"],
		"RankedEntityId":         store_text(source["RankedEntityId"]),
		"PurchaseCurrencyType":   2,
	}
}

// StoreCustomItem returns a custom avatar item record for a GUID (case
// insensitive), or nil Obj when there is none.
func StoreCustomItem(itemID any) Obj {
	wanted := store_text(itemID)
	if wanted == "" {
		return nil
	}
	items, _ := store_customDB()
	if rec, ok := items[strings.ToLower(wanted)]; ok {
		return rec
	}
	return store_syntheticCustomItem(wanted)
}

// StoreCustomItems returns all built-in custom avatar item records (cached).
func StoreCustomItems() []Obj {
	store_customDB()
	return storeCustomCache
}

// StorePurchaseInfo returns the purchase-info projection for a custom avatar
// item, or nil when the GUID is unknown.
func StorePurchaseInfo(itemID any) Obj {
	record := StoreCustomItem(itemID)
	if record == nil {
		return nil
	}
	currency := 2
	if v, ok := store_pyInt(record["PurchaseCurrencyType"]); ok {
		currency = v
	}
	return Obj{
		"ItemId": Obj{"itemType": 3, "itemId": record["CustomAvatarItemId"]},
		"PurchaseMethodId": Obj{
			"Type":     1,
			"NumberId": nil,
			"Guid":     record["CustomAvatarItemId"],
		},
		"Prices": []any{
			Obj{
				"CurrencyType": currency,
				"Price":        record["Price"],
				"StorefrontSaleData": Obj{
					"SalePercent":   0,
					"SaleStartDate": nil,
					"SaleEndDate":   nil,
				},
			},
		},
		"NewUntil":                   nil,
		"AvailableAt":                record["CreatedAt"],
		"AvailableUntil":             nil,
		"CanBeGifted":                true,
		"CanApplySubscriberDiscount": false,
		"SubscribersOnly":            false,
		"IsFeatured":                 Truthy(record["IsFeatured"]),
	}
}
