from homeassistant import config_entries

class GuardianConfigFlow(config_entries.ConfigFlow, domain='ha_guardian'):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id('ha_guardian')
        self._abort_if_unique_id_configured()
        if user_input is not None:
            return self.async_create_entry(title='HA Guardian', data={})
        return self.async_show_form(step_id='user')

    @staticmethod
    def async_get_options_flow(config_entry):
        return GuardianOptionsFlow()

class GuardianOptionsFlow(config_entries.OptionsFlow):
    async def async_step_init(self, user_input=None):
        import voluptuous as vol
        from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType
        if user_input is not None:
            return self.async_create_entry(title='', data={
                'feeds_enabled': user_input['feeds_enabled'],
                'abuseipdb_key': '' if user_input.get('clear_key') else (user_input.get('abuseipdb_key','').strip() or self.config_entry.options.get('abuseipdb_key','')),
            })
        return self.async_show_form(step_id='init',data_schema=vol.Schema({
            vol.Required('feeds_enabled',default=self.config_entry.options.get('feeds_enabled',True)):bool,
            vol.Optional('abuseipdb_key',default=''):TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            vol.Optional('clear_key',default=False):bool,
        }))
