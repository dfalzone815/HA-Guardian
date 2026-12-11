from homeassistant.components.sensor import SensorEntity
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity import DeviceInfo
from . import DOMAIN

async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([GuardianSensor(entry, key) for key in entry.runtime_data.metrics()])

class GuardianSensor(SensorEntity):
    _attr_should_poll = False
    _attr_has_entity_name = True
    _attr_icon = 'mdi:shield-search'

    def __init__(self, entry, key):
        self.guardian = entry.runtime_data
        self.key = key
        self._attr_name = key.replace('_', ' ').capitalize()
        self._attr_unique_id = f'{entry.entry_id}_{key}'
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, entry.entry_id)}, name='HA Guardian', manufacturer='HA Guardian', model='Security Center RC6')

    @property
    def native_value(self):
        return self.guardian.metrics()[self.key]

    async def async_added_to_hass(self):
        self.async_on_remove(async_dispatcher_connect(self.hass, self.guardian.signal, self.async_write_ha_state))
