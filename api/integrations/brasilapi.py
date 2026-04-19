import requests

class BrasilAPI:
    BASE_URL = 'https://brasilapi.com.br/api'

    @staticmethod
    def get_cep(cep):
        response = requests.get(f'{BrasilAPI.BASE_URL}/cep/v2/{cep}')
        return response.json()

    @staticmethod
    def get_cnpj(cnpj):
        response = requests.get(f'{BrasilAPI.BASE_URL}/cnpj/v2/{cnpj}')
        return response.json()

    @staticmethod
    def get_cpf(cpf):
        response = requests.get(f'{BrasilAPI.BASE_URL}/cpf/v2/{cpf}')
        return response.json()

    @staticmethod
    def get_bank(bank_code):
        response = requests.get(f'{BrasilAPI.BASE_URL}/bank/v2/{bank_code}')
        return response.json()